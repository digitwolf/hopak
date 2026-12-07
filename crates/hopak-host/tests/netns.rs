//! The host adapter against a real kernel, inside a scratch user and network namespace.
//!
//! Every test here is ignored by default and refuses to run anywhere but in a fresh network namespace that
//! holds nothing but `lo`. `crates/hopak-host/netns-test.sh` runs each one in its own `unshare -Urnmpf
//! --mount-proc`: an unprivileged user namespace whose root owns a new network namespace, mount namespace
//! and `/proc`, and nothing of the host's. No test needs root or `sudo`, and none can change the host's
//! interfaces, routes, sysctls, mounts or ruleset.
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
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};

use common::{BOX, HUB, KIOSK, NEWBOX, STOCK, Scene, T0, tunnel};
use hopak_core::defense::{BanKey, DefenseMode};
use hopak_core::{DeviceId, IpNet};
use hopak_host::{
    AddressChange, AgentForwarding, BanHandle, DEFAULT_GW_QUIC_PORT, DEFAULT_GW_WG_PORT, DEFAULT_PIN_TTL,
    DEFAULT_QUIC_PORT, DefenseFilterConfig, ExitTableChange, FLOOD_PORTS_SET, FilterParams, Flag, FlagChange,
    ForwardFlag, HostError, HostState, IfName, KNOWN_PEER_EP_V4_SET, KNOWN_PEER_EP_V6_SET, KernelSupport,
    LinkMonitor, LinuxHost, NfSetKey, NflogError, NflogKind, NflogReader, NftTable, PINNED_SET, Proc,
    RouteChange, SysctlError, UDP_BAN_V4_SET, UDP_BAN_V6_NET_SET, UDP_BAN_V6_SET, UplinkChange, UplinkFault,
    VIRTIO_NET_HDR_LEN, doctor, exit_table_text, open_linux_tun, open_linux_tun_with_offload,
    read_defense_host, read_exit_table, read_nft_table,
};
use hopak_proto::Roles;

/// Stops unless this process is in a network namespace of its own, made for the test.
fn scratch_namespace() {
    assert_eq!(
        std::env::var("HOPAK_NETNS_TEST").as_deref(),
        Ok("1"),
        "run these tests through crates/hopak-host/netns-test.sh, which gives each a namespace of its own"
    );
    let dev = std::fs::read_to_string("/proc/self/net/dev").unwrap();
    let links: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next())
        .map(str::trim)
        .collect();
    assert_eq!(
        links,
        ["lo"],
        "this is not a fresh network namespace: refusing to change it"
    );
}

/// Runs a command inside the namespace and returns its standard output.
fn sh(args: &[&str]) -> String {
    let output = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Creates the two WireGuard interfaces, as the kernel backend would; a dummy where the WireGuard module
/// cannot be loaded from a user namespace.
fn create_links() {
    for name in ["hpk0", "hpk-gw0"] {
        create_link(name);
    }
}

/// Creates one WireGuard interface, or a dummy where the WireGuard module cannot be loaded.
fn create_link(name: &str) {
    let wireguard = Command::new("ip")
        .args(["link", "add", name, "type", "wireguard"])
        .status()
        .unwrap();
    if !wireguard.success() {
        sh(&["ip", "link", "add", name, "type", "dummy"]);
    }
}

fn block_on<F: Future>(future: F) -> F::Output {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(future)
}

fn hub_state() -> HostState {
    let netmap = Scene::home().with_invite().netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    HostState::from_netmap(&netmap, FilterParams::default())
}

/// The rules of one chain as `nft list` prints them, or as the generator wrote them, with the generator's
/// numbers put into the names `nft` prints for them.
fn rules(text: &str, chain: &str) -> Vec<String> {
    let start = format!("\tchain {chain} {{");
    text.lines()
        .skip_while(|line| *line != start)
        .skip(1)
        .take_while(|line| *line != "\t}")
        .map(|line| {
            line.trim()
                .replace("icmp type 8 ", "icmp type echo-request ")
                .replace("icmpv6 type 128 ", "icmpv6 type echo-request ")
                .replace("{ \"hpk0\", \"hpk-gw0\" }", "{ \"hpk-gw0\", \"hpk0\" }")
        })
        .collect()
}

/// Asserts that the listing holds the rules of the generated text, chain for chain and in order.
///
/// `nft` joins adjacent prefixes of a set into one range when it stores them: the box's two relay
/// prefixes, which follow each other, are listed as one range.
fn same_rules(listed: &str, generated: &str) {
    let generated = generated.replace(
        "{ fd63:dcd:2966:1001::/64, fd63:dcd:2966:1002::/64 }",
        "{ fd63:dcd:2966:1001::-fd63:dcd:2966:1002:ffff:ffff:ffff:ffff }",
    );
    for chain in ["input", "forward", "output", "postrouting"] {
        let (got, wrote) = (rules(listed, chain), rules(&generated, chain));
        let differ: Vec<(&String, &String)> = got.iter().zip(&wrote).filter(|(a, b)| a != b).collect();
        assert_eq!(differ, [], "chain {chain}");
        assert_eq!(got.len(), wrote.len(), "chain {chain}");
    }
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn nft_accepts_the_text_of_every_fixture_netmap() {
    scratch_namespace();
    let ports = concat!(
        "version = 1\n[[allow]]\nsrc = [\"kind:spoke\"]\ndst = [\"hub\"]\n",
        "ports = [\"icmp\", \"tcp/22\", \"udp/5000-5100\"]\n"
    );
    let cases = [
        (Scene::home().with_invite(), HUB, vec![STOCK, KIOSK]),
        (Scene::home(), BOX, vec![]),
        (Scene::home(), common::VPS, vec![]),
        (Scene::home(), common::GW2, vec![common::TABLET]),
        (Scene::home().with_policy(ports), HUB, vec![STOCK, KIOSK]),
        (
            Scene::home().with_policy("version = 1\n[[allow]]\nsrc = [\"nobody\"]\n"),
            HUB,
            vec![STOCK],
        ),
        // The internet exit: one exit spoke, two, and two on the gateway of the second hub.
        (
            Scene::home().with_invite().with_exit(STOCK, true),
            HUB,
            vec![STOCK, KIOSK],
        ),
        (
            Scene::home()
                .with_invite()
                .with_exit(STOCK, true)
                .with_exit(KIOSK, true),
            HUB,
            vec![STOCK, KIOSK],
        ),
        (
            Scene::home().with_exit(common::TABLET, true),
            common::GW2,
            vec![common::TABLET],
        ),
    ];
    let nft = hopak_host::Nft::default();
    block_on(async {
        for (scene, me, held) in cases {
            let netmap = scene.netmap(me, &held, T0 + 60);
            let state = HostState::from_netmap(&netmap, FilterParams::default());
            nft.check(state.filter())
                .await
                .unwrap_or_else(|error| panic!("node {me}: {error}"));
        }
    });
    // The exit table, for one uplink and for several.
    for uplinks in [&["up0"][..], &["wlan0", "eth0.100", "up0"][..]] {
        nft_file(&["-c", "-f"], &exit_table_text(&uplink_set(uplinks)));
    }
}

/// Runs `nft` with these arguments and a file holding `text` as the last one.
fn nft_file(args: &[&str], text: &str) -> String {
    let file = tempfile::Builder::new()
        .prefix("nft")
        .suffix(".nft")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    std::fs::write(file.path(), text).unwrap();
    let mut all = vec!["nft"];
    all.extend(args);
    all.push(file.path().to_str().unwrap());
    sh(&all)
}

fn uplink(name: &str) -> IfName {
    IfName::new(name).unwrap()
}

fn uplink_set(names: &[&str]) -> BTreeSet<IfName> {
    names.iter().map(|name| uplink(name)).collect()
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn nft_accepts_the_bootstrap_text_and_reads_it_back_rule_for_rule() {
    scratch_namespace();
    let nft = hopak_host::Nft::default();
    let mut ported = Scene::home();
    ported.roster.params.as_mut().unwrap().control_port = 9765;
    let state = ported.state();
    let params = state.roster().map(|roster| roster.object().params());
    let with_roster = hopak_host::BootstrapHost::new(
        hopak_proto::Ula::from_mesh_id(&common::mesh()),
        common::node(NEWBOX),
        common::node(HUB),
        params,
    );
    block_on(async {
        for tunnel in [tunnel(NEWBOX), tunnel(BOX), with_roster] {
            let state = HostState::bootstrap(&tunnel);
            nft.check(state.filter())
                .await
                .unwrap_or_else(|error| panic!("{tunnel:?}: {error}"));
            nft.apply(state.filter()).await.unwrap();
            let listed = nft.list_table().await.unwrap().expect("the table is in force");
            same_rules(&listed, state.filter().as_str());
        }
    });
    assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet hopak");
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_filter_is_applied_and_reads_back_rule_for_rule() {
    scratch_namespace();
    let nft = hopak_host::Nft::default();
    let hub = hub_state();
    let other = HostState::from_netmap(&Scene::home().netmap(BOX, &[], T0 + 60), FilterParams::default());
    block_on(async {
        assert_eq!(read_nft_table(&nft).await.unwrap(), NftTable::Absent);
        assert_eq!(nft.list_table().await.unwrap(), None);
        nft.apply(hub.filter()).await.unwrap();
        let listed = nft.list_table().await.unwrap().expect("the table is in force");
        for chain in ["input", "forward", "output"] {
            assert_eq!(
                rules(&listed, chain),
                rules(hub.filter().as_str(), chain),
                "chain {chain}"
            );
        }
        assert!(
            listed.contains("\tset pinned {\n\t\ttype ipv6_addr\n\t\tflags timeout\n\t}"),
            "{listed}"
        );
        // Applying it again replaces the table with the same one, and another text replaces it whole.
        nft.apply(hub.filter()).await.unwrap();
        assert_eq!(nft.list_table().await.unwrap().as_deref(), Some(listed.as_str()));
        nft.apply(other.filter()).await.unwrap();
        let replaced = nft.list_table().await.unwrap().unwrap();
        same_rules(&replaced, other.filter().as_str());
        assert_eq!(read_nft_table(&nft).await.unwrap(), NftTable::Present);
    });
    assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet hopak");
}

/// Asserts what the hub's state puts on the host: the routes with their attributes, the addresses on
/// `hpk0` without duplicate address detection, and both interfaces up.
fn assert_hub_configured() {
    let routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
    assert!(
        routes.contains("100.80.7.0/24 dev hpk0 scope link mtu 1280 advmss 1160"),
        "{routes}"
    );
    assert!(
        routes.contains("100.80.7.20 dev hpk-gw0 scope link src 100.80.7.1"),
        "{routes}"
    );
    let routes6 = sh(&["ip", "-o", "-6", "route", "show", "proto", "87"]);
    assert!(
        routes6.contains("fd63:dcd:2966::/64 dev hpk0 metric 1024 mtu 1280 advmss 1140"),
        "{routes6}"
    );
    assert!(
        routes6.contains("fd63:dcd:2966::14 dev hpk-gw0 src fd63:dcd:2966::1"),
        "{routes6}"
    );
    let addresses = sh(&["ip", "-o", "address", "show", "dev", "hpk0"]);
    assert!(addresses.contains("inet 100.80.7.1/32"), "{addresses}");
    assert!(addresses.contains("inet6 fd63:dcd:2966::1/128"), "{addresses}");
    assert!(
        addresses.contains("inet6 fd63:dcd:2966:1002::1/128"),
        "{addresses}"
    );
    assert!(
        !addresses.contains("tentative"),
        "no duplicate address detection: {addresses}"
    );
    for name in ["hpk0", "hpk-gw0"] {
        let link = sh(&["ip", "-o", "link", "show", name]);
        assert!(link.contains(",UP"), "{link}");
    }
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_host_is_brought_to_a_state_by_difference_and_keeps_what_is_not_ours() {
    scratch_namespace();
    create_links();
    // A route that is not ours, on our interface, and one on another interface: both must stay.
    sh(&["ip", "link", "set", "hpk0", "up"]);
    sh(&["ip", "link", "add", "lan0", "type", "dummy"]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    sh(&["ip", "address", "add", "192.0.2.10/24", "dev", "lan0"]);
    sh(&[
        "ip",
        "route",
        "add",
        "198.51.100.0/24",
        "dev",
        "hpk0",
        "proto",
        "static",
    ]);
    // A link-local address, which the kernel adds to some links and which is the kernel's.
    sh(&["ip", "-6", "address", "add", "fe80::1/64", "dev", "hpk0", "nodad"]);
    let hub = hub_state();
    let the_box = HostState::from_netmap(&Scene::home().netmap(BOX, &[], T0 + 60), FilterParams::default());
    let fewer_spokes = HostState::from_netmap(
        &Scene::home().netmap(HUB, &[KIOSK], T0 + 60),
        FilterParams::default(),
    );
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);

        let first = host.apply(&hub).await.unwrap();
        // The test brought hpk0 up for its own route; the spoke device was down.
        assert_eq!(first.brought_up, [DeviceId::Gateway], "{first:?}");
        assert!(first.filter_replaced);
        let added: Vec<String> = first
            .addresses
            .iter()
            .map(|change| format!("{change:?}"))
            .collect();
        assert_eq!(
            added.len(),
            3,
            "two app addresses and one transport address: {added:?}"
        );
        assert!(
            first
                .routes
                .iter()
                .all(|change| matches!(change, RouteChange::Added(_))),
            "{first:?}"
        );

        assert_hub_configured();

        // The same state again changes nothing.
        let again = host.apply(&hub).await.unwrap();
        assert!(again.is_empty(), "{again:?}");

        // A flush of the ruleset behind the agent, as a restart of `nftables.service` does, is repaired by
        // the next apply of the same state.
        sh(&["nft", "flush", "ruleset"]);
        let repaired = host.apply(&hub).await.unwrap();
        assert!(repaired.filter_replaced, "{repaired:?}");
        assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet hopak");

        // One spoke fewer: its two routes go, nothing else is touched.
        let fewer = host.apply(&fewer_spokes).await.unwrap();
        let mut removed: Vec<String> = fewer.routes.iter().map(|change| format!("{change:?}")).collect();
        removed.sort();
        assert_eq!(removed.len(), 2, "{fewer:?}");
        assert!(
            fewer
                .routes
                .iter()
                .all(|change| matches!(change, RouteChange::Removed(_))),
            "{fewer:?}"
        );
        assert!(
            fewer.addresses.is_empty() && fewer.brought_up.is_empty(),
            "{fewer:?}"
        );

        // Another node's state: new addresses before the old ones go, and the spoke routes leave with the
        // spoke device, which the box does not have.
        let moved = host.apply(&the_box).await.unwrap();
        let first_removal = moved
            .addresses
            .iter()
            .position(|change| matches!(change, AddressChange::Removed(..)));
        let last_addition = moved
            .addresses
            .iter()
            .rposition(|change| matches!(change, AddressChange::Added(..)));
        assert!(last_addition < first_removal, "{moved:?}");
        let routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
        assert!(!routes.contains("hpk-gw0"), "{routes}");
        let addresses = sh(&["ip", "-o", "address", "show", "dev", "hpk0"]);
        assert!(
            addresses.contains("inet 100.80.7.3/32") && !addresses.contains("100.80.7.1/32"),
            "{addresses}"
        );

        // What is not ours is where it was.
        let link_local = sh(&["ip", "-o", "-6", "address", "show", "dev", "hpk0"]);
        assert!(link_local.contains("inet6 fe80::1/64"), "{link_local}");
        let all = sh(&["ip", "-o", "route", "show"]);
        assert!(all.contains("198.51.100.0/24 dev hpk0 proto static"), "{all}");
        assert!(all.contains("192.0.2.0/24 dev lan0 proto kernel"), "{all}");
        assert_eq!(
            host.lan_addresses(Some(Scene::home().netmap(BOX, &[], T0 + 60).address_plan()))
                .await
                .unwrap(),
            ["192.0.2.10".parse::<std::net::IpAddr>().unwrap()]
        );
        drop(host);
        task.abort();
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_lan_addresses_lead_with_the_default_route_and_leave_out_containers() {
    scratch_namespace();
    // Decision-log row 139: a LAN with the default route, Docker's bridge, a link that is down and another
    // LAN, which sorts first. The default route's interface comes first, and the bridge and the down link
    // publish nothing.
    for command in [
        &["ip", "link", "add", "lan0", "type", "dummy"][..],
        &["ip", "address", "add", "192.0.2.10/24", "dev", "lan0"],
        &["ip", "link", "set", "lan0", "up"],
        &["ip", "link", "add", "docker0", "type", "dummy"],
        &["ip", "address", "add", "172.17.0.1/16", "dev", "docker0"],
        &["ip", "link", "set", "docker0", "up"],
        &["ip", "link", "add", "lan1", "type", "dummy"],
        &["ip", "address", "add", "198.51.100.20/24", "dev", "lan1"],
        &["ip", "link", "add", "lan2", "type", "dummy"],
        &["ip", "address", "add", "10.0.0.2/24", "dev", "lan2"],
        &["ip", "link", "set", "lan2", "up"],
        &["ip", "route", "add", "default", "via", "192.0.2.1", "dev", "lan0"],
    ] {
        sh(command);
    }
    block_on(async {
        let (host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let ip = |text: &str| text.parse::<std::net::IpAddr>().unwrap();
        assert_eq!(
            host.lan_addresses(None).await.unwrap(),
            [ip("192.0.2.10"), ip("10.0.0.2")]
        );
        drop(host);
        task.abort();
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_changed_mesh_mtu_replaces_the_app_routes_in_place() {
    scratch_namespace();
    create_links();
    let mut wider = Scene::home().with_invite();
    wider.roster.params.as_mut().unwrap().mtu = 1400;
    let wider = HostState::from_netmap(
        &wider.netmap(HUB, &[STOCK, KIOSK], T0 + 60),
        FilterParams::default(),
    );
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        let changed = host.apply(&wider).await.unwrap();
        assert_eq!(changed.routes.len(), 2, "{changed:?}");
        assert!(
            changed
                .routes
                .iter()
                .all(|change| matches!(change, RouteChange::Replaced(_))),
            "{changed:?}"
        );
        let routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
        assert!(
            routes.contains("100.80.7.0/24 dev hpk0 scope link mtu 1400 advmss 1280"),
            "{routes}"
        );
        let routes6 = sh(&["ip", "-o", "-6", "route", "show", "proto", "87"]);
        assert!(
            routes6.contains("fd63:dcd:2966::/64 dev hpk0 metric 1024 mtu 1400 advmss 1260"),
            "{routes6}"
        );
        drop(host);
        task.abort();
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_missing_interface_and_disabled_ipv6_are_named() {
    scratch_namespace();
    let hub = hub_state();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let err = host.apply(&hub).await.unwrap_err();
        assert!(
            matches!(
                err,
                HostError::LinkMissing {
                    device: DeviceId::Mesh
                }
            ),
            "{err:?}"
        );
        // A missing interface is named before anything changes: no table was written either.
        assert_eq!(sh(&["nft", "list", "tables"]), "");
        create_links();
        std::fs::write("/proc/sys/net/ipv6/conf/hpk0/disable_ipv6", "1").unwrap();
        assert_eq!(Proc::default().ipv6_disabled(DeviceId::Mesh), Flag::On);
        let err = host.apply(&hub).await.unwrap_err();
        assert!(
            matches!(
                err,
                HostError::Ipv6Disabled {
                    device: DeviceId::Mesh
                }
            ),
            "{err:?}"
        );
        assert_eq!(
            doctor::ipv6(Proc::default().ipv6_disabled(DeviceId::Mesh)).status,
            doctor::Status::Fail
        );
        std::fs::write("/proc/sys/net/ipv6/conf/hpk0/disable_ipv6", "0").unwrap();
        host.apply(&hub).await.unwrap();
        drop(host);
        task.abort();
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_doctor_reads_the_namespace() {
    scratch_namespace();
    create_links();
    let proc = Proc::default();
    let flags = proc.forwarding(&[DeviceId::Mesh, DeviceId::Gateway]);
    assert_ne!(flags.ipv4, Flag::Missing, "{flags:?}");
    assert_eq!(flags.interfaces.len(), 2);
    let finding = doctor::forwarding(&flags, hopak_host::AgentForwarding::default());
    assert_ne!(finding.status, doctor::Status::Unknown, "{finding}");
    assert_eq!(proc.ipv6_disabled(DeviceId::Mesh), Flag::Off);
    let release = proc.kernel_release().unwrap();
    assert_ne!(
        doctor::kernel(&release, hopak_proto::Roles::NONE).status,
        doctor::Status::Unknown
    );
}

/// A TCP echo server on every port named in its arguments, on both address families: each line it reads is
/// sent back after `echo `. It ends by itself after a minute, so a failed test leaves nothing running.
const ECHO_SERVER: &str = r#"
import socket, sys, threading
def echo(conn):
    with conn:
        for line in conn.makefile("rb"):
            conn.sendall(b"echo " + line)
def serve(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    s.listen(16)
    while True:
        conn, _ = s.accept()
        threading.Thread(target=echo, args=(conn,), daemon=True).start()
for port in sys.argv[1:]:
    threading.Thread(target=serve, args=(int(port),), daemon=True).start()
print("ready", flush=True)
threading.Event().wait(60)
"#;

/// A TCP client bound to the source address of its first argument, connecting to the second at the port
/// of the third. It prints `connected`, `refused` or `timeout`; then, for each line of its input, it sends a
/// line and prints `ok` when the echo comes back within the time-out and `timeout` when it does not.
const ECHO_CLIENT: &str = r#"
import socket, sys
src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
conn = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, socket.SOCK_STREAM)
conn.settimeout(2)
conn.bind((src, 0))
try:
    conn.connect((dst, port))
except ConnectionRefusedError:
    print("refused", flush=True)
    sys.exit(0)
except OSError:
    print("timeout", flush=True)
    sys.exit(0)
print("connected", flush=True)
replies = conn.makefile("rb")
for _ in sys.stdin:
    conn.sendall(b"x\n")
    try:
        print("ok" if replies.readline() == b"echo x\n" else "closed", flush=True)
    except OSError:
        print("timeout", flush=True)
        sys.exit(0)
"#;

/// Processes a test started, killed when it ends, also when it fails.
#[derive(Default)]
struct Children(Vec<Child>);

impl Children {
    /// Starts a process that prints one line when it is ready, and waits for that line.
    fn start(&mut self, args: &[&str]) -> ChildStdout {
        let mut child = Command::new(args[0])
            .args(&args[1..])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let mut ready = Vec::new();
        let mut reader = BufReader::new(&mut stdout);
        reader.read_until(b'\n', &mut ready).unwrap();
        assert_eq!(ready, b"ready\n", "{args:?}");
        self.0.push(child);
        stdout
    }
}

impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _best_effort = child.kill();
            let _best_effort = child.wait();
        }
    }
}

/// The command prefix that runs a program in the network namespace of process `pid`.
fn inside(pid: u32) -> Vec<String> {
    ["nsenter", "-t", &pid.to_string(), "-n"]
        .map(String::from)
        .to_vec()
}

/// One TCP exchange: connects from `src` to `dst` at `port`, run with `prefix`, and sends `lines` lines.
/// Returns what the client printed, one word per step.
fn tcp(prefix: &[String], src: &str, dst: &str, port: u16, lines: usize) -> Vec<String> {
    let port = port.to_string();
    let mut args: Vec<&str> = prefix.iter().map(String::as_str).collect();
    args.extend(["python3", "-c", ECHO_CLIENT, src, dst, &port]);
    let mut child = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all("go\n".repeat(lines).as_bytes()).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(String::from)
        .collect()
}

/// Whether one echo request from `src` to `dst`, run with `prefix`, is answered within a second.
fn ping(prefix: &[String], src: &str, dst: &str) -> bool {
    let mut args: Vec<&str> = prefix.iter().map(String::as_str).collect();
    args.extend(["ping", "-n", "-q", "-c", "1", "-W", "1", "-I", src, dst]);
    Command::new(args[0])
        .args(&args[1..])
        .stdout(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// The box's state under a policy text.
fn box_state(policy: &str) -> HostState {
    let netmap = Scene::home().with_policy(policy).netmap(BOX, &[], T0 + 60);
    HostState::from_netmap(&netmap, FilterParams::default())
}

/// Real packets through the generated table (DESIGN.md sections 8.1 and 8.3): the box's table in this
/// namespace, a second namespace that stands for the mesh behind `hpk0` (a veth pair, so no WireGuard is
/// needed) and for the LAN behind `lan0`. The policy lets the hub reach the box on TCP 2222 alone.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn packets_meet_the_destination_rule_the_reply_direction_rule_and_the_final_drop() {
    scratch_namespace();
    let allow = "version = 1\n[[allow]]\nsrc = [\"hub\"]\ndst = [\"box\"]\nports = [\"tcp/2222\"]\n";
    let narrowed = "version = 1\n[[allow]]\nsrc = [\"nas\"]\ndst = [\"box\"]\nports = [\"tcp/2222\"]\n";
    let mut children = Children::default();
    // The other side: a namespace of its own, kept by a process that sleeps.
    let mut holder = Command::new("unshare")
        .args(["-n", "sh", "-c", "echo ready; exec sleep 120"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut line = String::new();
        BufReader::new(holder.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
    }
    let pid = holder.id();
    children.0.push(holder);
    let peer = inside(pid);
    let run_peer = |args: &[&str]| {
        let mut all: Vec<&str> = peer.iter().map(String::as_str).collect();
        all.extend(args);
        sh(&all);
    };
    let pid_text = pid.to_string();
    sh(&["ip", "link", "set", "lo", "up"]);
    sh(&[
        "ip",
        "link",
        "add",
        "hpk0",
        "address",
        "02:00:00:00:00:03",
        "type",
        "veth",
        "peer",
        "name",
        "peer0",
        "address",
        "02:00:00:00:00:01",
        "netns",
        &pid_text,
    ]);
    sh(&[
        "ip", "link", "add", "lan0", "type", "veth", "peer", "name", "lan-peer", "netns", &pid_text,
    ]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    sh(&["ip", "address", "add", "192.0.2.3/24", "dev", "lan0"]);
    // The reverse-path filter must not be what drops a spoofed source: the table is under test.
    for key in ["all", "default", "lan0", "hpk0"] {
        std::fs::write(format!("/proc/sys/net/ipv4/conf/{key}/rp_filter"), "0").unwrap();
    }
    run_peer(&["ip", "link", "set", "lo", "up"]);
    for link in ["peer0", "lan-peer"] {
        run_peer(&["ip", "link", "set", link, "up"]);
    }
    // Nor may the other side's: it receives the box's answers on the interface it did not send from.
    run_peer(&[
        "sh",
        "-c",
        "for flag in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \"$flag\"; done",
    ]);
    // The hub (node 1) and the nas (node 4) behind the mesh device; a LAN host behind the LAN.
    for address in ["100.80.7.1/32", "100.80.7.4/32"] {
        run_peer(&["ip", "address", "add", address, "dev", "peer0"]);
    }
    for address in ["fd63:dcd:2966::1/128", "fd63:dcd:2966::4/128"] {
        run_peer(&["ip", "address", "add", address, "dev", "peer0", "nodad"]);
    }
    run_peer(&["ip", "address", "add", "192.0.2.9/24", "dev", "lan-peer"]);
    run_peer(&["ip", "route", "add", "100.80.7.3/32", "dev", "peer0"]);
    run_peer(&[
        "ip",
        "route",
        "add",
        "192.0.2.3/32",
        "dev",
        "peer0",
        "table",
        "100",
    ]);
    // The box answers no ARP for its LAN address on `hpk0`; the packet must still arrive there.
    run_peer(&[
        "ip",
        "neigh",
        "add",
        "192.0.2.3",
        "lladdr",
        "02:00:00:00:00:03",
        "dev",
        "peer0",
        "nud",
        "permanent",
    ]);
    run_peer(&["ip", "-6", "route", "add", "fd63:dcd:2966::3/128", "dev", "peer0"]);
    // The table drops neighbour discovery on `hpk0`, as it would on WireGuard, which needs none.
    run_peer(&[
        "ip",
        "-6",
        "neigh",
        "add",
        "fd63:dcd:2966::3",
        "lladdr",
        "02:00:00:00:00:03",
        "dev",
        "peer0",
        "nud",
        "permanent",
    ]);

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&box_state(allow)).await.unwrap();
        drop(host);
        task.abort();
    });
    for neighbour in ["fd63:dcd:2966::1", "fd63:dcd:2966::4"] {
        sh(&[
            "ip",
            "-6",
            "neigh",
            "add",
            neighbour,
            "lladdr",
            "02:00:00:00:00:01",
            "dev",
            "hpk0",
            "nud",
            "permanent",
        ]);
    }

    children.start(&["python3", "-c", ECHO_SERVER, "2222", "2223"]);
    let mut peer_server: Vec<&str> = peer.iter().map(String::as_str).collect();
    peer_server.extend(["python3", "-c", ECHO_SERVER, "3333"]);
    children.start(&peer_server);
    let here: Vec<String> = Vec::new();

    // A compiled rule opens its port, on both address families, and the final drop closes the next one.
    assert_eq!(
        tcp(&peer, "100.80.7.1", "100.80.7.3", 2222, 1),
        ["connected", "ok"]
    );
    assert_eq!(
        tcp(&peer, "fd63:dcd:2966::1", "fd63:dcd:2966::3", 2222, 1),
        ["connected", "ok"]
    );
    assert_eq!(tcp(&peer, "100.80.7.1", "100.80.7.3", 2223, 0), ["timeout"]);
    assert_eq!(
        tcp(&peer, "fd63:dcd:2966::1", "fd63:dcd:2966::3", 2223, 0),
        ["timeout"]
    );
    // A member without a rule reaches nothing, and echo requests come from visible nodes alone.
    assert_eq!(tcp(&peer, "100.80.7.4", "100.80.7.3", 2222, 0), ["timeout"]);
    assert!(ping(&peer, "100.80.7.1", "100.80.7.3"));
    assert!(ping(&peer, "fd63:dcd:2966::1", "fd63:dcd:2966::3"));
    assert!(!ping(&peer, "100.80.7.4", "100.80.7.3"));

    // The destination rule: an allowed source reaches no address of the box but its mesh addresses.
    let mut peer_table: Vec<&str> = peer.iter().map(String::as_str).collect();
    peer_table.extend([
        "ip",
        "rule",
        "add",
        "from",
        "100.80.7.1",
        "to",
        "192.0.2.3",
        "table",
        "100",
    ]);
    sh(&peer_table);
    assert_eq!(tcp(&peer, "100.80.7.1", "192.0.2.3", 2222, 0), ["timeout"]);

    // The LAN is ufw's business and passes, but a mesh source on it is dropped.
    assert_eq!(tcp(&peer, "192.0.2.9", "192.0.2.3", 2223, 1), ["connected", "ok"]);
    // Without the drop the box would answer it through `hpk0`, where the source is routed.
    assert_eq!(tcp(&peer, "100.80.7.4", "192.0.2.3", 2223, 0), ["timeout"]);

    // The reply direction: what the box opens to the hub comes back, though the hub may open nothing on
    // the box but port 2222, on both address families.
    assert_eq!(
        tcp(&here, "100.80.7.3", "100.80.7.1", 3333, 2),
        ["connected", "ok", "ok"]
    );
    assert_eq!(
        tcp(&here, "fd63:dcd:2966::3", "fd63:dcd:2966::1", 3333, 2),
        ["connected", "ok", "ok"]
    );

    // A narrowed policy stops an open flow at its next packet in the original direction.
    let mut args: Vec<&str> = peer.iter().map(String::as_str).collect();
    args.extend(["python3", "-c", ECHO_CLIENT, "100.80.7.1", "100.80.7.3", "2222"]);
    let mut open = Command::new(args[0])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = open.stdin.take().unwrap();
    let mut said = BufReader::new(open.stdout.take().unwrap());
    children.0.push(open);
    let mut next = || {
        let mut line = String::new();
        said.read_line(&mut line).unwrap();
        line.trim().to_owned()
    };
    assert_eq!(next(), "connected");
    input.write_all(b"go\n").unwrap();
    assert_eq!(next(), "ok");
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&box_state(narrowed)).await.unwrap();
        drop(host);
        task.abort();
    });
    input.write_all(b"go\n").unwrap();
    assert_eq!(next(), "timeout");
}

/// The routes of this agent's protocol, IPv4 and IPv6, one per line.
fn our_routes() -> String {
    let mut routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
    routes.push_str(&sh(&["ip", "-o", "-6", "route", "show", "proto", "87"]));
    routes
}

/// The addresses on `hpk0` that are the agent's: every one but the IPv6 link-local ones.
fn our_addresses() -> Vec<String> {
    sh(&["ip", "-o", "address", "show", "dev", "hpk0"])
        .lines()
        .filter(|line| !line.contains("scope link"))
        .filter_map(|line| line.split_whitespace().nth(3).map(str::to_owned))
        .collect()
}

/// A newcomer's host through its join (DESIGN.md section 3.4, ISSUES #47): nothing, then the bootstrap
/// tunnel, then the netmap of a member that holds no record of the coordinator host yet with the tunnel's
/// needs beside it, then the netmap alone once it does.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_joins_states_follow_each_other_by_difference() {
    scratch_namespace();
    create_links();
    // A route that is not ours, which every state must leave alone.
    sh(&["ip", "link", "set", "hpk0", "up"]);
    sh(&[
        "ip",
        "-6",
        "route",
        "add",
        "2001:db8:7::/64",
        "dev",
        "hpk0",
        "proto",
        "static",
    ]);
    let bootstrap = HostState::bootstrap(&tunnel(BOX));
    let beside = HostState::from_netmap(
        &Scene::home().without_record(HUB).netmap(BOX, &[], T0 + 60),
        FilterParams::default(),
    )
    .with_bootstrap(&tunnel(BOX));
    let member = HostState::from_netmap(&Scene::home().netmap(BOX, &[], T0 + 60), FilterParams::default());
    let nft = hopak_host::Nft::default();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);

        // Nothing, then the bootstrap tunnel: the own app address alone, one route to the hub's app
        // address with the app routes' MTU and TCP limit, and the tunnel's table.
        let first = host.apply(&bootstrap).await.unwrap();
        assert!(first.filter_replaced, "{first:?}");
        assert_eq!(our_addresses(), ["fd63:dcd:2966::3/128"]);
        let routes = our_routes();
        assert_eq!(routes.lines().count(), 1, "{routes}");
        assert!(
            routes.contains("fd63:dcd:2966::1 dev hpk0 metric 1024 mtu 1280 advmss 1140"),
            "{routes}"
        );
        same_rules(
            &nft.list_table().await.unwrap().expect("the tunnel's table"),
            bootstrap.filter().as_str(),
        );
        let again = host.apply(&bootstrap).await.unwrap();
        assert!(again.is_empty(), "{again:?}");

        // A roster lists the box, which holds no record of the hub yet: the netmap's addresses and routes
        // come in first, and the tunnel's route, which the app IPv6 route covers, goes.
        let joined = host.apply(&beside).await.unwrap();
        assert_eq!(beside.bootstrap_route(), None);
        assert!(joined.filter_replaced, "{joined:?}");
        assert!(
            joined
                .routes
                .iter()
                .any(|change| matches!(change, RouteChange::Removed(dst) if dst.prefix_len() == 128)),
            "{joined:?}"
        );
        let mut addresses = our_addresses();
        addresses.sort();
        assert_eq!(
            addresses,
            [
                "100.80.7.3/32",
                "fd63:dcd:2966:1002::3/128",
                "fd63:dcd:2966::3/128"
            ]
        );
        let routes = our_routes();
        assert!(!routes.contains("fd63:dcd:2966::1 dev"), "{routes}");
        assert!(
            routes.contains("fd63:dcd:2966::/64 dev hpk0 metric 1024 mtu 1280 advmss 1140"),
            "{routes}"
        );
        same_rules(
            &nft.list_table().await.unwrap().unwrap(),
            beside.filter().as_str(),
        );

        // The record of the hub arrives: the netmap alone, with the hub's transport address too.
        host.apply(&member).await.unwrap();
        assert!(our_addresses().contains(&"fd63:dcd:2966:1001::3/128".to_owned()));
        same_rules(
            &nft.list_table().await.unwrap().unwrap(),
            member.filter().as_str(),
        );
        drop(host);
        task.abort();
    });
    // What is not ours is where it was.
    let all = sh(&["ip", "-o", "-6", "route", "show"]);
    assert!(all.contains("2001:db8:7::/64 dev hpk0 proto static"), "{all}");
}

/// A newcomer whose join fails: from its tunnel to nothing of the agent's, as an agent that holds no roster
/// leaves the host (DESIGN.md section 3.4, ISSUES #47). The link stays, with what is not ours.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_failed_join_leaves_nothing_of_the_agents_and_a_later_apply_writes_its_table() {
    scratch_namespace();
    create_links();
    sh(&["ip", "link", "set", "hpk0", "up"]);
    sh(&[
        "ip",
        "-6",
        "route",
        "add",
        "2001:db8:7::/64",
        "dev",
        "hpk0",
        "proto",
        "static",
    ]);
    let bootstrap = HostState::bootstrap(&tunnel(NEWBOX));
    let nft = hopak_host::Nft::default();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&bootstrap).await.unwrap();
        let retired = host.withdraw().await.unwrap();
        assert!(retired.filter_removed, "{retired:?}");
        assert_eq!(retired.routes.len(), 1, "{retired:?}");
        assert_eq!(retired.addresses.len(), 1, "{retired:?}");
        assert_eq!(our_addresses(), Vec::<String>::new());
        assert_eq!(our_routes(), "");
        assert_eq!(nft.list_table().await.unwrap(), None);
        assert_eq!(sh(&["nft", "list", "tables"]), "");
        // Again: nothing to take away.
        let nothing = host.withdraw().await.unwrap();
        assert!(nothing.is_empty(), "{nothing:?}");
        // A later apply writes its table, though the host adapter wrote that text before.
        let again = host.apply(&bootstrap).await.unwrap();
        assert!(again.filter_replaced, "{again:?}");
        drop(host);
        task.abort();
    });
    let all = sh(&["ip", "-o", "-6", "route", "show"]);
    assert!(all.contains("2001:db8:7::/64 dev hpk0 proto static"), "{all}");
    let link = sh(&["ip", "-o", "link", "show", "hpk0"]);
    assert!(link.contains(",UP"), "{link}");
}

/// Whether `hpk0` is up.
fn hpk0_up() -> bool {
    sh(&["ip", "-o", "link", "show", "hpk0"]).contains(",UP")
}

/// A first apply, as of a newcomer whose `nft` fails: while no table of the agent's is in force, the table
/// goes first, so an `nft` that cannot write it leaves `hpk0` down, as the kernel backend created it, and
/// without the tunnel's address and route (DESIGN.md section 8.3): ufw's `allow in on hpk0` would pass
/// everything to them. The same holds after a withdrawal, which leaves the link up.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_table_that_cannot_be_written_leaves_hpk0_down_and_without_the_tunnels_address_and_route() {
    scratch_namespace();
    create_links();
    let bootstrap = HostState::bootstrap(&tunnel(NEWBOX));
    // `false` reads nothing and fails: an `nft` that refuses every text.
    let refusing = || LinuxHost::connect(hopak_host::Nft::new("false")).unwrap();
    block_on(async {
        let (mut host, connection) = refusing();
        let task = tokio::spawn(connection);
        for _ in 0..2 {
            let err = host.apply(&bootstrap).await.unwrap_err();
            assert!(matches!(err, HostError::Filter(_)), "{err:?}");
            assert!(!hpk0_up(), "{}", sh(&["ip", "-o", "link", "show", "hpk0"]));
            assert_eq!(our_addresses(), Vec::<String>::new());
            assert_eq!(our_routes(), "");
        }
        drop(host);
        task.abort();

        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let applied = host.apply(&bootstrap).await.unwrap();
        assert_eq!(applied.brought_up, [DeviceId::Mesh], "{applied:?}");
        assert!(applied.filter_replaced, "{applied:?}");
        host.withdraw().await.unwrap();
        drop(host);
        task.abort();

        // Withdrawn, with the link up: an `nft` that fails adds nothing either.
        let (mut host, connection) = refusing();
        let task = tokio::spawn(connection);
        let err = host.apply(&bootstrap).await.unwrap_err();
        assert!(matches!(err, HostError::Filter(_)), "{err:?}");
        assert!(hpk0_up());
        assert_eq!(our_addresses(), Vec::<String>::new());
        assert_eq!(our_routes(), "");
        drop(host);
        task.abort();
    });
    assert_eq!(sh(&["nft", "list", "tables"]), "");
}

#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn withdrawing_without_the_devices_takes_away_the_routes_and_the_table() {
    scratch_namespace();
    sh(&["ip", "link", "add", "lan0", "type", "dummy"]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    // A route of the agent's protocol on another interface, as a run that crashed could leave.
    sh(&[
        "ip",
        "route",
        "add",
        "203.0.113.0/24",
        "dev",
        "lan0",
        "proto",
        "87",
    ]);
    block_on(async {
        let nft = hopak_host::Nft::default();
        nft.apply(HostState::bootstrap(&tunnel(NEWBOX)).filter())
            .await
            .unwrap();
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let report = host.withdraw().await.unwrap();
        assert!(report.filter_removed && report.routes.len() == 1, "{report:?}");
        assert_eq!(our_routes(), "");
        assert_eq!(nft.list_table().await.unwrap(), None);
        drop(host);
        task.abort();
    });
}

/// Starts a namespace that stands for the hub, node 1, behind `hpk0`, a veth pair (so no WireGuard is
/// needed), and for a LAN host, 192.0.2.9, behind `lan0`, and gives this namespace, the box, node 3,
/// 192.0.2.3 on `lan0`. The table drops neighbour discovery on `hpk0`, as it would on WireGuard, which needs
/// none, so the hub knows the box's link address. The command prefix that runs a program there comes
/// back; the namespace lives until `children` is dropped.
fn hub_behind_hpk0(children: &mut Children) -> Vec<String> {
    let mut holder = Command::new("unshare")
        .args(["-n", "sh", "-c", "echo ready; exec sleep 120"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut line = String::new();
        BufReader::new(holder.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
    }
    let pid = holder.id();
    children.0.push(holder);
    let peer = inside(pid);
    let run_peer = |args: &[&str]| {
        let mut all: Vec<&str> = peer.iter().map(String::as_str).collect();
        all.extend(args);
        sh(&all);
    };
    let pid_text = pid.to_string();
    sh(&["ip", "link", "set", "lo", "up"]);
    sh(&[
        "ip",
        "link",
        "add",
        "hpk0",
        "address",
        "02:00:00:00:00:03",
        "type",
        "veth",
        "peer",
        "name",
        "peer0",
        "address",
        "02:00:00:00:00:01",
        "netns",
        &pid_text,
    ]);
    sh(&[
        "ip", "link", "add", "lan0", "type", "veth", "peer", "name", "lan-peer", "netns", &pid_text,
    ]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    sh(&["ip", "address", "add", "192.0.2.3/24", "dev", "lan0"]);
    run_peer(&["ip", "link", "set", "lo", "up"]);
    for link in ["peer0", "lan-peer"] {
        run_peer(&["ip", "link", "set", link, "up"]);
    }
    run_peer(&[
        "ip",
        "address",
        "add",
        "fd63:dcd:2966::1/128",
        "dev",
        "peer0",
        "nodad",
    ]);
    run_peer(&["ip", "address", "add", "192.0.2.9/24", "dev", "lan-peer"]);
    run_peer(&["ip", "-6", "route", "add", "fd63:dcd:2966::3/128", "dev", "peer0"]);
    run_peer(&[
        "ip",
        "-6",
        "neigh",
        "add",
        "fd63:dcd:2966::3",
        "lladdr",
        "02:00:00:00:00:03",
        "dev",
        "peer0",
        "nud",
        "permanent",
    ]);
    peer
}

/// Brings this namespace's host to `state`.
fn apply_state(state: &HostState) {
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(state).await.unwrap();
        drop(host);
        task.abort();
    });
}

/// Real packets through the bootstrap tunnel's table (DESIGN.md section 3.4), as `tests/m2-netns.sh` case
/// 1a asks of it: this namespace is the box, a newcomer, and [`hub_behind_hpk0`] the hub and a LAN host.
/// The agent's stream to the hub's control port passes and lives on when the netmap's table replaces the
/// tunnel's; nothing else passes through `hpk0` either way, and the LAN is left to ufw.
///
/// The rule that keeps an unprivileged user's socket from the control port is not exercised: `unshare -Urn`
/// maps one user, root.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn packets_through_the_bootstrap_tunnel_reach_the_control_port_alone() {
    scratch_namespace();
    let mut children = Children::default();
    let peer = hub_behind_hpk0(&mut children);
    apply_state(&HostState::bootstrap(&tunnel(BOX)));
    sh(&[
        "ip",
        "-6",
        "neigh",
        "add",
        "fd63:dcd:2966::1",
        "lladdr",
        "02:00:00:00:00:01",
        "dev",
        "hpk0",
        "nud",
        "permanent",
    ]);
    // The hub's control port, another port of it, and a port of the box.
    let mut hub_server: Vec<&str> = peer.iter().map(String::as_str).collect();
    hub_server.extend(["python3", "-c", ECHO_SERVER, "8765", "8022"]);
    children.start(&hub_server);
    children.start(&["python3", "-c", ECHO_SERVER, "2222"]);
    let here: Vec<String> = Vec::new();

    // Out: the agent's stream to the control port, and nothing else.
    assert_eq!(
        tcp(&here, "fd63:dcd:2966::3", "fd63:dcd:2966::1", 8765, 2),
        ["connected", "ok", "ok"]
    );
    assert_eq!(
        tcp(&here, "fd63:dcd:2966::3", "fd63:dcd:2966::1", 8022, 0),
        ["timeout"]
    );
    assert!(!ping(&here, "fd63:dcd:2966::3", "fd63:dcd:2966::1"));
    // In: nothing that is not a reply.
    assert_eq!(
        tcp(&peer, "fd63:dcd:2966::1", "fd63:dcd:2966::3", 2222, 0),
        ["timeout"]
    );
    assert!(!ping(&peer, "fd63:dcd:2966::1", "fd63:dcd:2966::3"));
    // The LAN is not the table's business.
    assert_eq!(tcp(&peer, "192.0.2.9", "192.0.2.3", 2222, 1), ["connected", "ok"]);

    // A stream open when the netmap's table replaces the tunnel's goes on.
    let mut open = Command::new("python3")
        .args(["-c", ECHO_CLIENT, "fd63:dcd:2966::3", "fd63:dcd:2966::1", "8765"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = open.stdin.take().unwrap();
    let mut said = BufReader::new(open.stdout.take().unwrap());
    children.0.push(open);
    let mut next = || {
        let mut line = String::new();
        said.read_line(&mut line).unwrap();
        line.trim().to_owned()
    };
    assert_eq!(next(), "connected");
    input.write_all(b"go\n").unwrap();
    assert_eq!(next(), "ok");
    apply_state(
        &HostState::from_netmap(
            &Scene::home().without_record(HUB).netmap(BOX, &[], T0 + 60),
            FilterParams::default(),
        )
        .with_bootstrap(&tunnel(BOX)),
    );
    input.write_all(b"go\n").unwrap();
    assert_eq!(next(), "ok");
    // And a new one opens through the netmap's table, while the netmap has no peer for the hub.
    assert_eq!(
        tcp(&here, "fd63:dcd:2966::3", "fd63:dcd:2966::1", 8765, 1),
        ["connected", "ok"]
    );
}

/// The forwarding flags a gateway wants, in the order a state lists them.
const GATEWAY_FLAGS: [ForwardFlag; 4] = [
    ForwardFlag::Ipv4(DeviceId::Mesh),
    ForwardFlag::Ipv4(DeviceId::Gateway),
    ForwardFlag::Ipv6(DeviceId::Mesh),
    ForwardFlag::Ipv6(DeviceId::Gateway),
];

/// The file of a sysctl key in this namespace.
fn sysctl_path(key: &str) -> PathBuf {
    key.split('.')
        .fold(PathBuf::from("/proc/sys"), |path, part| path.join(part))
}

/// A sysctl of this namespace, without its line end.
fn sysctl(key: &str) -> String {
    std::fs::read_to_string(sysctl_path(key))
        .unwrap()
        .trim()
        .to_owned()
}

/// Writes a sysctl of this namespace, as something behind the agent would.
fn set_sysctl(key: &str, value: &str) {
    std::fs::write(sysctl_path(key), value).unwrap();
}

/// Makes `/proc/sys` read-only in this namespace's own `/proc`, as a container runtime does. It needs the
/// mount namespace and the `/proc` of `netns-test.sh`, and leaves the host's alone.
fn read_only_proc_sys() {
    sh(&["mount", "--bind", "/proc/sys", "/proc/sys"]);
    sh(&["mount", "-o", "remount,bind,ro", "/proc/sys"]);
    let refused = std::fs::write(sysctl_path("net.ipv4.conf.lo.forwarding"), "0").unwrap_err();
    assert_eq!(refused.raw_os_error(), Some(30), "EROFS: {refused}");
}

/// How the `nft` of a [`ScriptedNft`] fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fail {
    /// It runs the real `nft`.
    Nothing,
    /// It refuses every `nft -f`, as with a text the kernel will not load, and lists as the real one does.
    Writes,
    /// It refuses every call, `nft list` too, as a broken or missing program would.
    Everything,
}

/// An `nft` that runs the real one, fails as the test says ([`Fail`]), and records at each `nft -f` the four
/// forwarding flags of the agent's interfaces as they stand when the table is written, in the order of
/// [`GATEWAY_FLAGS`]: what the order of an apply's steps leaves for the table's write to see.
struct ScriptedNft {
    dir: tempfile::TempDir,
}

impl ScriptedNft {
    const SCRIPT: &str = r#"#!/bin/sh
dir=${0%/*}
if [ "$1" = "-f" ]; then
    line=
    for key in ipv4/conf/hpk0/forwarding ipv4/conf/hpk-gw0/forwarding \
        ipv6/conf/hpk0/force_forwarding ipv6/conf/hpk-gw0/force_forwarding; do
        line="$line$(cat "/proc/sys/net/$key" 2>/dev/null || echo -)"
    done
    echo "$line" >>"$dir/writes"
    if [ -e "$dir/fail-writes" ]; then
        cat >/dev/null
        echo "refused by the test" >&2
        exit 1
    fi
fi
if [ -e "$dir/fail-all" ]; then
    cat >/dev/null
    echo "refused by the test" >&2
    exit 1
fi
exec nft "$@"
"#;

    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::Builder::new()
            .prefix("nft")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let script = dir.path().join("nft");
        std::fs::write(&script, Self::SCRIPT).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir }
    }

    fn nft(&self) -> hopak_host::Nft {
        hopak_host::Nft::new(self.dir.path().join("nft"))
    }

    fn fail(&self, fail: Fail) {
        for (name, on) in [
            ("fail-writes", fail == Fail::Writes),
            ("fail-all", fail == Fail::Everything),
        ] {
            let marker = self.dir.path().join(name);
            if on {
                std::fs::write(&marker, "").unwrap();
            } else if marker.exists() {
                std::fs::remove_file(&marker).unwrap();
            }
        }
    }

    /// The flags at each `nft -f` so far, such as `0000` for all four off.
    fn writes(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("writes"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// The values of the four flags in this namespace, in the order of [`GATEWAY_FLAGS`].
fn ours() -> [String; 4] {
    GATEWAY_FLAGS.map(|flag| sysctl(&flag.key()))
}

/// The hub's flags under the netmap's states (DESIGN.md sections 6.7 and 9.2): a gateway sets the four
/// flags of its interfaces, under its own table alone, and writes no other sysctl; when the role goes it
/// clears them, the IPv4 ones that were on before it too; a run that never was a gateway leaves flags it
/// finds on alone; and one that finds them on, as after a restart, writes nothing until the role goes.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_gateway_sets_the_four_flags_of_its_interfaces_and_writes_no_other() {
    scratch_namespace();
    create_links();
    sh(&["ip", "link", "add", "lan0", "type", "dummy"]);
    // The namespace takes its IPv4 switches from the host it runs on: start from off.
    for flag in GATEWAY_FLAGS {
        set_sysctl(&flag.key(), "0");
    }
    let others = [
        "net.ipv4.ip_forward",
        "net.ipv4.conf.all.forwarding",
        "net.ipv4.conf.default.forwarding",
        "net.ipv4.conf.lan0.forwarding",
        "net.ipv4.conf.lo.forwarding",
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.default.forwarding",
        "net.ipv6.conf.default.force_forwarding",
        "net.ipv6.conf.lan0.forwarding",
        "net.ipv6.conf.lan0.force_forwarding",
    ];
    let before: Vec<String> = others.iter().map(|key| sysctl(key)).collect();
    let the_box = HostState::from_netmap(&Scene::home().netmap(BOX, &[], T0 + 60), FilterParams::default());
    block_on(async {
        // An `nft` that refuses every text: no table is in force, so no flag is set either.
        let (mut refusing, connection) = LinuxHost::connect(hopak_host::Nft::new("false")).unwrap();
        let task = tokio::spawn(connection);
        let error = refusing.apply(&hub_state()).await.unwrap_err();
        assert!(matches!(error, HostError::Filter(_)), "{error:?}");
        assert_eq!(ours(), ["0", "0", "0", "0"]);
        assert_eq!(refusing.forwarding().kept().count(), 0);
        drop(refusing);
        task.abort();

        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let first = host.apply(&hub_state()).await.unwrap();
        assert_eq!(first.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
        assert_hub_configured();
        assert_eq!(ours(), ["1", "1", "1", "1"]);
        assert_eq!(host.forwarding().faults().count(), 0);
        let again = host.apply(&hub_state()).await.unwrap();
        assert!(again.is_empty(), "{again:?}");
        // The role goes: hpk-gw0 stays, since the kernel backend owns it, and both interfaces lose their
        // flags.
        let gone = host.apply(&the_box).await.unwrap();
        assert_eq!(gone.forwarding, GATEWAY_FLAGS.map(FlagChange::Cleared));
        assert_eq!(ours(), ["0", "0", "0", "0"]);
        drop(host);
        task.abort();

        // A new run that is no gateway leaves flags that something else set alone.
        for flag in GATEWAY_FLAGS {
            set_sysctl(&flag.key(), "1");
        }
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        assert_eq!(host.apply(&the_box).await.unwrap().forwarding, []);
        assert_eq!(ours(), ["1", "1", "1", "1"]);
        // It becomes a gateway: the flags are on, nothing is written; the role goes: they are cleared.
        assert_eq!(host.apply(&hub_state()).await.unwrap().forwarding, []);
        let gone = host.apply(&the_box).await.unwrap();
        assert_eq!(gone.forwarding, GATEWAY_FLAGS.map(FlagChange::Cleared));
        assert_eq!(ours(), ["0", "0", "0", "0"]);
        drop(host);
        task.abort();
    });
    let after: Vec<String> = others.iter().map(|key| sysctl(key)).collect();
    assert_eq!(after, before, "{others:?}");
}

/// A reset behind the agent (DESIGN.md section 6.7): a write of 0 to `net.ipv6.conf.all.forwarding` clears
/// every `force_forwarding`, a change of `net.ipv4.ip_forward` every IPv4 flag. The next apply finds all four
/// off, sets them again, counts the resets, and leaves the switches as it found them; the doctor reports it.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_reset_behind_the_agent_is_found_set_again_and_reported() {
    scratch_namespace();
    create_links();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        assert_eq!(host.forwarding().resets(), 0);
        set_sysctl("net.ipv6.conf.all.forwarding", "0");
        set_sysctl("net.ipv4.ip_forward", "1");
        set_sysctl("net.ipv4.ip_forward", "0");
        for flag in GATEWAY_FLAGS {
            assert_eq!(sysctl(&flag.key()), "0", "{flag} is reset by the switch");
        }
        let agent = || AgentForwarding {
            forwards: true,
            ..AgentForwarding::default()
        };
        let flags = || Proc::default().forwarding(&[DeviceId::Mesh, DeviceId::Gateway]);
        assert_eq!(doctor::forwarding(&flags(), agent()).status, doctor::Status::Fail);

        let again = host.apply(&hub_state()).await.unwrap();
        assert_eq!(again.forwarding, GATEWAY_FLAGS.map(FlagChange::Reset));
        assert_eq!(host.forwarding().resets(), 4);
        for flag in GATEWAY_FLAGS {
            assert_eq!(sysctl(&flag.key()), "1", "{flag}");
        }
        assert_eq!(sysctl("net.ipv6.conf.all.forwarding"), "0");
        assert_eq!(sysctl("net.ipv4.ip_forward"), "0");
        let finding = doctor::forwarding(
            &flags(),
            AgentForwarding {
                resets: host.forwarding().resets(),
                ..agent()
            },
        );
        assert_eq!(finding.status, doctor::Status::Warn, "{finding}");
        drop(host);
        task.abort();
    });
}

/// A read-only `/proc/sys`, as in a container (`tests/docker`): a flag that is right is never written, one
/// that is wrong is a fault with the system's answer, and the rest of the state is applied all the same;
/// once the flag can be written, the next apply sets it.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_read_only_proc_sys_is_reported_and_the_rest_of_the_state_is_applied() {
    scratch_namespace();
    create_links();
    for flag in &GATEWAY_FLAGS[..3] {
        set_sysctl(&flag.key(), "1");
    }
    let spokes6 = ForwardFlag::Ipv6(DeviceId::Gateway);
    set_sysctl(&spokes6.key(), "0");
    read_only_proc_sys();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        for _ in 0..2 {
            let report = host.apply(&hub_state()).await.unwrap();
            assert_eq!(report.forwarding, []);
            assert_hub_configured();
            let faults: Vec<_> = host.forwarding().faults().collect();
            let [fault] = faults.as_slice() else {
                panic!("{faults:?}");
            };
            assert_eq!(fault.flag(), spokes6);
            let SysctlError::Write { source, .. } = fault.error() else {
                panic!("{fault:?}");
            };
            assert_eq!(source.raw_os_error(), Some(30), "EROFS: {source}");
        }
        assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet hopak");
        sh(&["umount", "/proc/sys"]);
        let report = host.apply(&hub_state()).await.unwrap();
        assert_eq!(report.forwarding, [FlagChange::Set(spokes6)]);
        assert_eq!(host.forwarding().faults().count(), 0);
        drop(host);
        task.abort();

        // Right values under a read-only `/proc/sys`: a new run finds nothing to write.
        read_only_proc_sys();
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let report = host.apply(&hub_state()).await.unwrap();
        assert_eq!(report.forwarding, []);
        assert_eq!(host.forwarding().faults().count(), 0);
        assert_eq!(host.forwarding().kept().collect::<Vec<_>>(), GATEWAY_FLAGS);
        drop(host);
        task.abort();
    });
}

/// The flags without the table (DESIGN.md sections 6.7 and 8.3): a gateway's flags go on after its table is
/// written; a flush that the next apply repairs leaves them on; but while no table of the agent's is known
/// to be in force, because `nft list` fails or the table cannot be written again, the flags the agent keeps
/// are off, and they go on again, as no reset, once the table is back.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_flags_are_off_while_no_table_of_the_agents_is_known_to_be_in_force() {
    scratch_namespace();
    create_links();
    for flag in GATEWAY_FLAGS {
        set_sysctl(&flag.key(), "0");
    }
    let nft = ScriptedNft::new();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.nft()).unwrap();
        let task = tokio::spawn(connection);
        let first = host.apply(&hub_state()).await.unwrap();
        assert_eq!(first.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
        // The table went in while the flags were still off.
        assert_eq!(nft.writes(), ["0000"]);
        // A flush that the next apply repairs: the flags stay on through it.
        sh(&["nft", "flush", "ruleset"]);
        let repaired = host.apply(&hub_state()).await.unwrap();
        assert!(repaired.filter_replaced, "{repaired:?}");
        assert_eq!(repaired.forwarding, []);
        assert_eq!(nft.writes(), ["0000", "1111"]);
        for fail in [Fail::Everything, Fail::Writes] {
            sh(&["nft", "flush", "ruleset"]);
            nft.fail(fail);
            for attempt in 0..2 {
                let error = host.apply(&hub_state()).await.unwrap_err();
                assert!(matches!(error, HostError::Filter(_)), "{fail:?}: {error:?}");
                assert_eq!(ours(), ["0", "0", "0", "0"], "{fail:?}, attempt {attempt}");
                assert_eq!(
                    host.forwarding().kept().collect::<Vec<_>>(),
                    GATEWAY_FLAGS,
                    "{fail:?}"
                );
            }
            nft.fail(Fail::Nothing);
            let back = host.apply(&hub_state()).await.unwrap();
            assert!(back.filter_replaced, "{fail:?}: {back:?}");
            assert_eq!(back.forwarding, GATEWAY_FLAGS.map(FlagChange::Set), "{fail:?}");
            // The table went in again before the flags.
            assert_eq!(nft.writes().last().map(String::as_str), Some("0000"), "{fail:?}");
            assert_eq!(ours(), ["1", "1", "1", "1"], "{fail:?}");
        }
        assert_eq!(host.forwarding().resets(), 0);
        assert_eq!(host.forwarding().faults().count(), 0);
        drop(host);
        task.abort();
    });
}

/// The table is checked first in every apply (DESIGN.md section 8.3, row 97): a flush is seen even when the
/// apply stops at a missing interface, or replaces the table with another text and cannot write it, and the
/// flags the agent keeps go off in both cases until the table is back.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_flush_is_seen_before_a_missing_interface_or_a_new_text_stops_the_apply() {
    scratch_namespace();
    create_links();
    set_sysctl("net.ipv4.conf.default.forwarding", "0");
    set_sysctl("net.ipv6.conf.default.force_forwarding", "0");
    for flag in GATEWAY_FLAGS {
        set_sysctl(&flag.key(), "0");
    }
    let mesh_flags = || {
        [
            ForwardFlag::Ipv4(DeviceId::Mesh),
            ForwardFlag::Ipv6(DeviceId::Mesh),
        ]
        .map(|flag| sysctl(&flag.key()))
    };
    let policy = concat!(
        "version = 1\n[[allow]]\nsrc = [\"phone-stock\"]\ndst = [\"box\"]\n",
        "ports = [\"icmp\", \"tcp/2222\"]\n"
    );
    let other_text = HostState::from_netmap(
        &Scene::home().with_policy(policy).netmap(HUB, &[STOCK], T0 + 60),
        FilterParams::default(),
    );
    assert_ne!(other_text.filter(), hub_state().filter());
    let nft = ScriptedNft::new();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.nft()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        assert_eq!(ours(), ["1", "1", "1", "1"]);
        // A flush, and hpk-gw0 gone: the apply stops at the missing interface, after it saw the table gone.
        sh(&["nft", "flush", "ruleset"]);
        sh(&["ip", "link", "del", "hpk-gw0"]);
        let error = host.apply(&hub_state()).await.unwrap_err();
        assert!(
            matches!(
                error,
                HostError::LinkMissing {
                    device: DeviceId::Gateway
                }
            ),
            "{error:?}"
        );
        assert_eq!(mesh_flags(), ["0", "0"]);
        create_link("hpk-gw0");
        host.apply(&hub_state()).await.unwrap();
        assert_eq!(ours(), ["1", "1", "1", "1"]);
        // A flush, and a state with another text whose table cannot be written.
        sh(&["nft", "flush", "ruleset"]);
        nft.fail(Fail::Writes);
        let error = host.apply(&other_text).await.unwrap_err();
        assert!(matches!(error, HostError::Filter(_)), "{error:?}");
        assert_eq!(ours(), ["0", "0", "0", "0"]);
        nft.fail(Fail::Nothing);
        let back = host.apply(&other_text).await.unwrap();
        assert_eq!(back.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
        assert_eq!(host.forwarding().resets(), 0);
        drop(host);
        task.abort();
    });
}

/// The order of a role change (DESIGN.md sections 6.7 and 9.2): the flags a gateway kept are cleared before
/// the member's table goes in, which no longer names `hpk-gw0`'s spoke rules, and also when that table cannot
/// be written.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_role_that_goes_clears_its_flags_before_the_next_table_is_written() {
    scratch_namespace();
    create_links();
    for flag in GATEWAY_FLAGS {
        set_sysctl(&flag.key(), "0");
    }
    let the_box = HostState::from_netmap(&Scene::home().netmap(BOX, &[], T0 + 60), FilterParams::default());
    let nft = ScriptedNft::new();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.nft()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        assert_eq!(ours(), ["1", "1", "1", "1"]);
        let gone = host.apply(&the_box).await.unwrap();
        assert_eq!(gone.forwarding, GATEWAY_FLAGS.map(FlagChange::Cleared));
        assert!(gone.filter_replaced, "{gone:?}");
        assert_eq!(nft.writes(), ["0000", "0000"]);
        // A gateway again, whose table goes in before its flags; then the role goes under an `nft` that
        // cannot write the member's table.
        let again = host.apply(&hub_state()).await.unwrap();
        assert_eq!(again.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
        assert_eq!(nft.writes().last().map(String::as_str), Some("0000"));
        nft.fail(Fail::Writes);
        let error = host.apply(&the_box).await.unwrap_err();
        assert!(matches!(error, HostError::Filter(_)), "{error:?}");
        assert_eq!(nft.writes().last().map(String::as_str), Some("0000"));
        assert_eq!(ours(), ["0", "0", "0", "0"]);
        assert_eq!(host.forwarding().kept().count(), 0);
        drop(host);
        task.abort();
    });
}

/// An interface deleted and created again behind the agent, as the kernel backend creates a deleted device
/// again at its next rebuild (M1 criterion 2c), starts from the `default` flags: the next apply sets its
/// flags and counts no reset. A reset of a flag on the same interface still counts.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn an_interface_created_again_is_set_afresh_and_counts_no_reset() {
    scratch_namespace();
    create_links();
    // New interfaces take these: off, whatever the host this namespace was made on has.
    set_sysctl("net.ipv4.conf.default.forwarding", "0");
    set_sysctl("net.ipv6.conf.default.force_forwarding", "0");
    for flag in GATEWAY_FLAGS {
        set_sysctl(&flag.key(), "0");
    }
    let spokes4 = ForwardFlag::Ipv4(DeviceId::Gateway);
    let spokes6 = ForwardFlag::Ipv6(DeviceId::Gateway);
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        sh(&["ip", "link", "del", "hpk-gw0"]);
        create_link("hpk-gw0");
        assert_eq!(ours(), ["1", "0", "1", "0"]);
        let again = host.apply(&hub_state()).await.unwrap();
        assert_eq!(
            again.forwarding,
            [FlagChange::Set(spokes4), FlagChange::Set(spokes6)]
        );
        assert_eq!(host.forwarding().resets(), 0);
        set_sysctl(&spokes6.key(), "0");
        let reset = host.apply(&hub_state()).await.unwrap();
        assert_eq!(reset.forwarding, [FlagChange::Reset(spokes6)]);
        assert_eq!(host.forwarding().resets(), 1);
        drop(host);
        task.abort();
    });
}

/// Starts a network namespace of its own, kept by a process that sleeps until `children` is dropped, and
/// gives back its pid and the command prefix that runs a program in it.
fn other_namespace(children: &mut Children) -> (String, Vec<String>) {
    let mut holder = Command::new("unshare")
        .args(["-n", "sh", "-c", "echo ready; exec sleep 120"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut line = String::new();
        BufReader::new(holder.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");
    }
    let pid = holder.id();
    children.0.push(holder);
    (pid.to_string(), inside(pid))
}

/// Runs a command with a prefix from [`inside`].
fn sh_in(prefix: &[String], args: &[&str]) -> String {
    let mut all: Vec<&str> = prefix.iter().map(String::as_str).collect();
    all.extend(args);
    sh(&all)
}

/// Adds a permanent neighbour entry: no ARP or neighbour discovery is needed, which the table would drop on
/// `hpk0` and which WireGuard does not have.
fn neighbour(prefix: &[String], addr: &str, lladdr: &str, dev: &str) {
    sh_in(
        prefix,
        &[
            "ip",
            "neigh",
            "add",
            addr,
            "lladdr",
            lladdr,
            "dev",
            dev,
            "nud",
            "permanent",
        ],
    );
}

/// Real packets through a gateway (DESIGN.md sections 8.3 and 9.2, M2 exit criterion 2): this namespace is
/// the hub with its spoke `phone-stock` installed; a second namespace stands for the spoke behind `hpk-gw0`
/// and a third for the box and the nas behind `hpk0` and a LAN host behind `lan0`, each joined by a veth
/// pair, so no WireGuard is needed. The policy lets the spoke reach the box by ping and on TCP 2222 alone.
/// The flags on, the spoke reaches the box as the policy says and nothing else; a reset of the flags stops
/// even that, and the next apply brings it back.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn a_spoke_reaches_the_mesh_only_with_the_flags_on_and_as_the_forward_chain_allows() {
    scratch_namespace();
    let policy = concat!(
        "version = 1\n[[allow]]\nsrc = [\"phone-stock\"]\ndst = [\"box\"]\n",
        "ports = [\"icmp\", \"tcp/2222\"]\n"
    );
    let state = HostState::from_netmap(
        &Scene::home().with_policy(policy).netmap(HUB, &[STOCK], T0 + 60),
        FilterParams::default(),
    );
    let mut children = Children::default();
    let (spoke_pid, spoke) = other_namespace(&mut children);
    let (mesh_pid, mesh) = other_namespace(&mut children);
    let here: Vec<String> = Vec::new();
    // The hub's interfaces: hpk-gw0 to the spoke, hpk0 to the box and the nas, lan0 to the LAN.
    for (name, mac, peer, peer_mac, pid) in [
        (
            "hpk-gw0",
            "02:00:00:00:00:01",
            "spoke0",
            "02:00:00:00:00:14",
            &spoke_pid,
        ),
        (
            "hpk0",
            "02:00:00:00:00:02",
            "mesh0",
            "02:00:00:00:00:03",
            &mesh_pid,
        ),
        (
            "lan0",
            "02:00:00:00:00:04",
            "lan-peer",
            "02:00:00:00:00:09",
            &mesh_pid,
        ),
    ] {
        sh(&[
            "ip",
            "link",
            "add",
            name,
            "address",
            mac,
            "type",
            "veth",
            "peer",
            "name",
            peer,
            "address",
            peer_mac,
            "netns",
            pid.as_str(),
        ]);
    }
    sh(&["ip", "link", "set", "lo", "up"]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    sh(&["ip", "address", "add", "192.0.2.1/24", "dev", "lan0"]);
    sh(&["ip", "address", "add", "2001:db8:9::1/64", "dev", "lan0", "nodad"]);
    // The reverse-path filter must not be what drops a packet: the flags and the table are under test.
    for key in ["all", "default", "lan0", "hpk0", "hpk-gw0"] {
        set_sysctl(&format!("net.ipv4.conf.{key}.rp_filter"), "0");
    }
    let quiet = concat!(
        "ip link set lo up; ",
        "for flag in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \"$flag\"; done"
    );
    for side in [&spoke, &mesh] {
        sh_in(side, &["sh", "-c", quiet]);
    }
    // The spoke: its two addresses, the mesh prefixes and the LAN through the gateway.
    sh_in(&spoke, &["ip", "link", "set", "spoke0", "up"]);
    sh_in(
        &spoke,
        &["ip", "address", "add", "100.80.7.20/32", "dev", "spoke0"],
    );
    sh_in(
        &spoke,
        &[
            "ip",
            "address",
            "add",
            "fd63:dcd:2966::14/128",
            "dev",
            "spoke0",
            "nodad",
        ],
    );
    for prefix in [
        "100.80.7.0/24",
        "192.0.2.0/24",
        "fd63:dcd:2966::/64",
        "2001:db8:9::/64",
    ] {
        sh_in(&spoke, &["ip", "route", "add", prefix, "dev", "spoke0"]);
    }
    for addr in [
        "100.80.7.3",
        "100.80.7.4",
        "192.0.2.9",
        "fd63:dcd:2966::3",
        "fd63:dcd:2966::4",
        "2001:db8:9::9",
    ] {
        neighbour(&spoke, addr, "02:00:00:00:00:01", "spoke0");
    }
    // The box (node 3) and the nas (node 4) behind hpk0, which route the spoke's addresses to the hub, as
    // the roster has them do; a LAN host behind lan0.
    for link in ["mesh0", "lan-peer"] {
        sh_in(&mesh, &["ip", "link", "set", link, "up"]);
    }
    for addr in ["100.80.7.3/32", "100.80.7.4/32"] {
        sh_in(&mesh, &["ip", "address", "add", addr, "dev", "mesh0"]);
    }
    for addr in ["fd63:dcd:2966::3/128", "fd63:dcd:2966::4/128"] {
        sh_in(&mesh, &["ip", "address", "add", addr, "dev", "mesh0", "nodad"]);
    }
    sh_in(
        &mesh,
        &["ip", "address", "add", "192.0.2.9/24", "dev", "lan-peer"],
    );
    sh_in(
        &mesh,
        &[
            "ip",
            "address",
            "add",
            "2001:db8:9::9/64",
            "dev",
            "lan-peer",
            "nodad",
        ],
    );
    for prefix in ["100.80.7.20/32", "fd63:dcd:2966::14/128"] {
        sh_in(&mesh, &["ip", "route", "add", prefix, "dev", "mesh0"]);
    }
    for addr in ["100.80.7.20", "fd63:dcd:2966::14"] {
        neighbour(&mesh, addr, "02:00:00:00:00:02", "mesh0");
    }
    neighbour(&mesh, "192.0.2.1", "02:00:00:00:00:04", "lan-peer");

    // The hub's state, with the four flags off at first, as on a host whose switches are off. One host
    // value for the whole test, so that it remembers having seen the flags on.
    for flag in GATEWAY_FLAGS {
        set_sysctl(&flag.key(), "0");
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = {
        let _entered = runtime.enter();
        let (host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        runtime.spawn(connection);
        host
    };
    let first = runtime.block_on(host.apply(&state)).unwrap();
    assert_eq!(first.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
    for addr in ["100.80.7.20", "fd63:dcd:2966::14"] {
        neighbour(&here, addr, "02:00:00:00:00:14", "hpk-gw0");
    }
    for addr in ["100.80.7.3", "100.80.7.4", "fd63:dcd:2966::3", "fd63:dcd:2966::4"] {
        neighbour(&here, addr, "02:00:00:00:00:03", "hpk0");
    }
    neighbour(&here, "192.0.2.9", "02:00:00:00:00:09", "lan0");
    neighbour(&here, "2001:db8:9::9", "02:00:00:00:00:09", "lan0");
    // What of the spoke's reaches the LAN host, counted where it arrives, so that a packet that cannot be
    // answered counts too.
    let probe = [
        "{ type filter hook prerouting priority -300; policy accept; }",
        "iifname \"lan-peer\" ip saddr 100.80.7.20 counter",
        "iifname \"lan-peer\" ip6 saddr fd63:dcd:2966::14 counter",
    ];
    sh_in(&mesh, &["nft", "add", "table", "inet", "probe"]);
    sh_in(&mesh, &["nft", "add", "chain", "inet", "probe", "seen", probe[0]]);
    for rule in &probe[1..] {
        sh_in(&mesh, &["nft", "add", "rule", "inet", "probe", "seen", rule]);
    }
    let reaches_lan = || lan_receives(&spoke, &mesh);
    let mut mesh_server: Vec<&str> = mesh.iter().map(String::as_str).collect();
    mesh_server.extend(["python3", "-c", ECHO_SERVER, "2222", "2223"]);
    children.start(&mesh_server);
    let mut spoke_server: Vec<&str> = spoke.iter().map(String::as_str).collect();
    spoke_server.extend(["python3", "-c", ECHO_SERVER, "3333"]);
    children.start(&spoke_server);

    let allowed = |expect_through: bool| {
        let want: &[&str] = if expect_through {
            &["connected", "ok"]
        } else {
            &["timeout"]
        };
        let lines = usize::from(expect_through);
        assert_eq!(tcp(&spoke, "100.80.7.20", "100.80.7.3", 2222, lines), want);
        assert_eq!(
            tcp(&spoke, "fd63:dcd:2966::14", "fd63:dcd:2966::3", 2222, lines),
            want
        );
        assert_eq!(ping(&spoke, "100.80.7.20", "100.80.7.3"), expect_through);
        assert_eq!(
            ping(&spoke, "fd63:dcd:2966::14", "fd63:dcd:2966::3"),
            expect_through
        );
    };
    // The flags on: what the policy allows, both address families, and nothing else.
    allowed(true);
    assert_eq!(tcp(&spoke, "100.80.7.20", "100.80.7.3", 2223, 0), ["timeout"]);
    assert_eq!(
        tcp(&spoke, "fd63:dcd:2966::14", "fd63:dcd:2966::3", 2223, 0),
        ["timeout"]
    );
    assert_eq!(tcp(&spoke, "100.80.7.20", "100.80.7.4", 2222, 0), ["timeout"]);
    assert!(!ping(&spoke, "fd63:dcd:2966::14", "fd63:dcd:2966::4"));
    // Not to the LAN, which the final drop of the forward chain keeps the spoke out of.
    assert_eq!(tcp(&spoke, "100.80.7.20", "192.0.2.9", 2223, 0), ["timeout"]);
    assert_eq!(reaches_lan(), [false, false]);
    // The box may not open a flow to the spoke: no rule allows it.
    assert_eq!(tcp(&mesh, "100.80.7.3", "100.80.7.20", 3333, 0), ["timeout"]);
    assert_eq!(
        tcp(&mesh, "fd63:dcd:2966::3", "fd63:dcd:2966::14", 3333, 0),
        ["timeout"]
    );

    // Reset behind the agent: the switches clear the flags, and nothing passes the gateway.
    set_sysctl("net.ipv6.conf.all.forwarding", "0");
    set_sysctl("net.ipv4.ip_forward", "1");
    set_sysctl("net.ipv4.ip_forward", "0");
    allowed(false);
    // The next apply finds them reset and sets them again.
    let again = runtime.block_on(host.apply(&state)).unwrap();
    assert_eq!(again.forwarding, GATEWAY_FLAGS.map(FlagChange::Reset));
    allowed(true);
    drop(host);

    // A restart after a roster took the gateway role away (ISSUES #55): the new run never wanted the flags,
    // so it leaves them on, and hpk-gw0 still carries the spoke. The forward chain names hpk-gw0 on every
    // node, so what the spoke sends towards the LAN still meets its final drop.
    let mut host = {
        let _entered = runtime.enter();
        let (host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        runtime.spawn(connection);
        host
    };
    let former = runtime.block_on(host.apply(&former_gateway())).unwrap();
    assert_eq!(former.forwarding, []);
    assert_eq!(ours(), ["1", "1", "1", "1"]);
    assert_eq!(reaches_lan(), [false, false]);
    assert!(!ping(&spoke, "100.80.7.20", "100.80.7.3"));
    drop(host);
}

/// The hub's state once a roster has taken its gateway role and its spokes away (ISSUES #55).
fn former_gateway() -> HostState {
    let mut scene = Scene::home();
    for member in &mut scene.roster.members {
        if member.node_id == u32::from(HUB) {
            member.roles &= !Roles::GATEWAY.bits();
            member.spoke_endpoint.clear();
        }
    }
    scene
        .roster
        .spokes
        .retain(|spoke| spoke.gateway != u32::from(HUB));
    let netmap = scene.netmap(HUB, &[], T0 + 60);
    assert!(netmap.gateway().is_none(), "no gateway any more");
    HostState::from_netmap(&netmap, FilterParams::default())
}

/// Whether one UDP datagram from the spoke reaches the LAN host behind the hub, for IPv4 and for IPv6: the
/// `seen` counters of table `inet probe` in the namespace `mesh` rise.
fn lan_receives(spoke: &[String], mesh: &[String]) -> [bool; 2] {
    let counts = || -> Vec<u64> {
        sh_in(mesh, &["nft", "list", "chain", "inet", "probe", "seen"])
            .lines()
            .filter_map(|line| line.split_once("counter packets "))
            .map(|(_, rest)| {
                rest.split_whitespace()
                    .next()
                    .and_then(|packets| packets.parse().ok())
                    .unwrap()
            })
            .collect()
    };
    let before = counts();
    for (src, dst) in [
        ("100.80.7.20", "192.0.2.9"),
        ("fd63:dcd:2966::14", "2001:db8:9::9"),
    ] {
        sh_in(
            spoke,
            &[
                "python3",
                "-c",
                concat!(
                    "import socket, sys\n",
                    "family = socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET\n",
                    "s = socket.socket(family, socket.SOCK_DGRAM)\n",
                    "s.bind((sys.argv[1], 0))\n",
                    "s.sendto(b'probe', (sys.argv[2], 9))\n",
                ),
                src,
                dst,
            ],
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let after = counts();
    assert_eq!((before.len(), after.len()), (2, 2), "{before:?} {after:?}");
    [after[0] > before[0], after[1] > before[1]]
}

// The internet exit (DESIGN.md sections 8.3 and 9.2, decision-log row 138).

/// The hub's state with node 20's internet exit granted, both spokes held, and these uplinks.
fn exit_hub(uplinks: &[&str]) -> HostState {
    let netmap = Scene::home()
        .with_invite()
        .with_exit(STOCK, true)
        .netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let names: Vec<IfName> = uplinks.iter().map(|name| uplink(name)).collect();
    HostState::from_netmap(&netmap, FilterParams::default()).with_uplinks(&names)
}

/// The tables of the ruleset, one `table <family> <name>` per line, sorted.
fn tables() -> Vec<String> {
    let mut found: Vec<String> = sh(&["nft", "list", "tables"])
        .lines()
        .map(str::to_owned)
        .collect();
    found.sort();
    found
}

/// The index of an interface of this namespace.
fn ifindex(name: &str) -> u32 {
    let line = sh(&["ip", "-o", "link", "show", name]);
    line.split(':').next().unwrap().trim().parse().unwrap()
}

/// The ownership record this namespace's boot and these flags give.
fn record_of(flags: &[(&str, u32)]) -> String {
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    flags
        .iter()
        .fold(format!("{}\n", boot.trim()), |text, (name, index)| {
            format!("{text}{name} {index}\n")
        })
}

/// A host on `runtime` that keeps its uplinks' record at `record`.
fn host_on(runtime: &tokio::runtime::Runtime, nft: hopak_host::Nft, record: &Path) -> LinuxHost {
    let _entered = runtime.enter();
    let (host, connection) = LinuxHost::connect(nft).unwrap();
    runtime.spawn(connection);
    host.with_uplink_record(record)
}

/// Starts the prerouting chain `seen` of table `inet probe` in a namespace, with a counter for each rule
/// named by its comment: what arrives there is counted before anything else sees it, so that a packet that
/// cannot be answered counts too.
fn probe(prefix: &[String], rules: &[(&str, &str)]) {
    sh_in(prefix, &["nft", "add", "table", "inet", "probe"]);
    sh_in(
        prefix,
        &[
            "nft",
            "add",
            "chain",
            "inet",
            "probe",
            "seen",
            "{ type filter hook prerouting priority -300; policy accept; }",
        ],
    );
    for (name, rule) in rules {
        let rule = format!("{rule} counter comment \"{name}\"");
        sh_in(prefix, &["nft", "add", "rule", "inet", "probe", "seen", &rule]);
    }
}

/// The packets a probe rule of [`probe`] counted.
fn count(prefix: &[String], name: &str) -> u64 {
    let tag = format!("comment \"{name}\"");
    let listed = sh_in(prefix, &["nft", "list", "chain", "inet", "probe", "seen"]);
    let line = listed
        .lines()
        .find(|line| line.contains(&tag))
        .unwrap_or_else(|| panic!("no probe {name}: {listed}"));
    let (_, rest) = line.split_once("counter packets ").unwrap();
    rest.split_whitespace().next().unwrap().parse().unwrap()
}

/// Whether the route lookup for `addr` fails in a namespace: it has no route there.
fn no_route(prefix: &[String], addr: &str) -> bool {
    let mut all: Vec<&str> = prefix.iter().map(String::as_str).collect();
    all.extend(["ip", "route", "get", addr]);
    !Command::new(all[0])
        .args(&all[1..])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success()
}

/// The world of an internet exit around this namespace, the hub, each part a namespace of its own joined
/// to the hub by a veth pair, so no WireGuard is needed:
///
/// - `phone` behind `hpk-gw0`: the exit spoke 100.80.7.20 and `fd63:dcd:2966::14` (node 20) and the spoke
///   without the exit, 100.80.7.21 (node 21). Its end has an MTU of 1500 and the hub's 1280, so it offers a
///   TCP segment size of 1460 that the clamp must bring to 1240.
/// - `router` behind the uplink `up0`, on the private 10.77.0.0/24, with 203.0.113.254 on its far side and
///   TCP listeners on ports 8080 and 8081 of both, the private one standing for a LAN host and the public
///   one for the router's public face.
/// - `inet` beyond the router: 203.0.113.80 and `2001:db8:1::80` with a listener on port 80, and no route to
///   the mesh.
/// - `side` behind the hub's `side0`: 192.0.2.9, a host that only the hub routes to, which the router may
///   try to reach through it.
///
/// `forwarding` is what `net.ipv4.conf.all.forwarding` and `default.forwarding` are set to before any
/// interface exists, so every interface of the hub starts from it, `up0` included. The reverse-path filter
/// is off everywhere: the flags and the tables are under test. Each part counts in table `inet probe`.
struct ExitWorld {
    phone: Vec<String>,
    router: Vec<String>,
    inet: Vec<String>,
    side: Vec<String>,
    record: tempfile::TempDir,
    children: Children,
}

impl ExitWorld {
    fn new(forwarding: &str) -> Self {
        for key in ["all", "default"] {
            set_sysctl(&format!("net.ipv4.conf.{key}.forwarding"), forwarding);
        }
        assert_eq!(sysctl("net.ipv4.ip_forward"), forwarding);
        let mut children = Children::default();
        let (phone_pid, phone) = other_namespace(&mut children);
        let (router_pid, router) = other_namespace(&mut children);
        let (inet_pid, inet) = other_namespace(&mut children);
        let (side_pid, side) = other_namespace(&mut children);
        sh(&[
            "ip",
            "link",
            "add",
            "hpk-gw0",
            "mtu",
            "1280",
            "address",
            "02:00:00:00:00:01",
            "type",
            "veth",
            "peer",
            "name",
            "p0",
            "mtu",
            "1500",
            "address",
            "02:00:00:00:00:14",
            "netns",
            &phone_pid,
        ]);
        create_link("hpk0");
        sh(&[
            "ip",
            "link",
            "add",
            "up0",
            "type",
            "veth",
            "peer",
            "name",
            "rlan",
            "netns",
            &router_pid,
        ]);
        sh(&[
            "ip", "link", "add", "side0", "type", "veth", "peer", "name", "s0", "netns", &side_pid,
        ]);
        sh_in(
            &router,
            &[
                "ip", "link", "add", "rwan", "type", "veth", "peer", "name", "i0", "netns", &inet_pid,
            ],
        );
        let quiet = concat!(
            "ip link set lo up; ",
            "for flag in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > \"$flag\"; done"
        );
        for part in [&Vec::new(), &phone, &router, &inet, &side] {
            sh_in(part, &["sh", "-c", quiet]);
        }
        let run = |prefix: &[String], commands: &[&[&str]]| {
            for command in commands {
                sh_in(prefix, command);
            }
        };
        run(
            &router,
            &[
                &["ip", "link", "set", "rlan", "up"],
                &["ip", "address", "add", "10.77.0.1/24", "dev", "rlan"],
                &[
                    "ip",
                    "address",
                    "add",
                    "2001:db8:77::1/64",
                    "dev",
                    "rlan",
                    "nodad",
                ],
                &["ip", "link", "set", "rwan", "up"],
                &["ip", "address", "add", "203.0.113.254/24", "dev", "rwan"],
                &[
                    "ip",
                    "address",
                    "add",
                    "2001:db8:1::254/64",
                    "dev",
                    "rwan",
                    "nodad",
                ],
                &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/conf/all/forwarding"],
                &["sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding"],
                &["ip", "route", "add", "192.0.2.0/24", "via", "10.77.0.2"],
            ],
        );
        run(
            &inet,
            &[
                &["ip", "link", "set", "i0", "up"],
                &["ip", "address", "add", "203.0.113.80/24", "dev", "i0"],
                &["ip", "address", "add", "2001:db8:1::80/64", "dev", "i0", "nodad"],
                &["ip", "route", "add", "10.77.0.0/24", "via", "203.0.113.254"],
                &["ip", "-6", "route", "add", "default", "via", "2001:db8:1::254"],
            ],
        );
        run(
            &side,
            &[
                &["ip", "link", "set", "s0", "up"],
                &["ip", "address", "add", "192.0.2.9/24", "dev", "s0"],
                &["ip", "route", "add", "default", "via", "192.0.2.1"],
            ],
        );
        run(
            &phone,
            &[
                &["ip", "link", "set", "p0", "up"],
                &["ip", "address", "add", "100.80.7.20/32", "dev", "p0"],
                &["ip", "address", "add", "100.80.7.21/32", "dev", "p0"],
                &[
                    "ip",
                    "address",
                    "add",
                    "fd63:dcd:2966::14/128",
                    "dev",
                    "p0",
                    "nodad",
                ],
            ],
        );
        for addr in ["100.80.7.1", "fd63:dcd:2966::1"] {
            neighbour(&phone, addr, "02:00:00:00:00:01", "p0");
        }
        run(
            &phone,
            &[
                &[
                    "ip",
                    "route",
                    "add",
                    "default",
                    "via",
                    "100.80.7.1",
                    "dev",
                    "p0",
                    "onlink",
                ],
                &[
                    "ip",
                    "-6",
                    "route",
                    "add",
                    "default",
                    "via",
                    "fd63:dcd:2966::1",
                    "dev",
                    "p0",
                    "onlink",
                ],
            ],
        );
        let here = Vec::new();
        run(
            &here,
            &[
                &["ip", "link", "set", "up0", "up"],
                &["ip", "address", "add", "10.77.0.2/24", "dev", "up0"],
                &["ip", "address", "add", "2001:db8:77::2/64", "dev", "up0", "nodad"],
                &["ip", "route", "add", "default", "via", "10.77.0.1", "dev", "up0"],
                &[
                    "ip",
                    "-6",
                    "route",
                    "add",
                    "default",
                    "via",
                    "2001:db8:77::1",
                    "dev",
                    "up0",
                ],
                &["ip", "link", "set", "side0", "up"],
                &["ip", "address", "add", "192.0.2.1/24", "dev", "side0"],
            ],
        );
        for addr in ["100.80.7.20", "100.80.7.21", "fd63:dcd:2966::14"] {
            neighbour(&here, addr, "02:00:00:00:00:14", "hpk-gw0");
        }
        probe(
            &inet,
            &[
                ("mesh-src", "ip saddr 100.64.0.0/10"),
                ("hub-src", "ip saddr 10.77.0.2"),
                (
                    "syn-1240",
                    "ip saddr 10.77.0.2 tcp flags & (syn | ack) == syn tcp option maxseg size 1240",
                ),
                (
                    "syn-other",
                    "ip saddr 10.77.0.2 tcp flags & (syn | ack) == syn tcp option maxseg size != 1240",
                ),
            ],
        );
        probe(
            &phone,
            &[
                (
                    "synack-1240",
                    concat!(
                        "ip saddr 203.0.113.80 tcp flags & (syn | ack) == syn | ack ",
                        "tcp option maxseg size 1240"
                    ),
                ),
                (
                    "synack-other",
                    concat!(
                        "ip saddr 203.0.113.80 tcp flags & (syn | ack) == syn | ack ",
                        "tcp option maxseg size != 1240"
                    ),
                ),
                (
                    "refused4",
                    "icmp type destination-unreachable icmp code admin-prohibited",
                ),
                (
                    "refused6",
                    "icmpv6 type destination-unreachable icmpv6 code admin-prohibited",
                ),
            ],
        );
        probe(
            &router,
            &[
                ("mesh-src", "iifname \"rlan\" ip saddr 100.64.0.0/10"),
                ("lan-host", "iifname \"rlan\" ip daddr 10.77.0.1 tcp dport 8080"),
                (
                    "public-face",
                    "iifname \"rlan\" ip daddr 203.0.113.254 tcp dport 8081",
                ),
            ],
        );
        probe(&side, &[("from-router", "ip saddr 10.77.0.1")]);
        for (prefix, ports) in [(&inet, &["80"][..]), (&router, &["8080", "8081"][..])] {
            let mut server: Vec<&str> = prefix.iter().map(String::as_str).collect();
            server.extend(["python3", "-c", ECHO_SERVER]);
            server.extend(ports);
            children.start(&server);
        }
        let record = tempfile::Builder::new()
            .prefix("state")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        Self {
            phone,
            router,
            inet,
            side,
            record,
            children,
        }
    }

    /// The uplinks' ownership record file.
    fn record(&self) -> PathBuf {
        self.record.path().join("uplink-forwarding")
    }

    /// The record's text, or `None` while there is no record file.
    fn recorded(&self) -> Option<String> {
        std::fs::read_to_string(self.record()).ok()
    }

    /// One TCP exchange from the phone, from `src` to `dst` at `port`.
    fn tcp(&self, src: &str, dst: &str, port: u16) -> Vec<String> {
        tcp(&self.phone, src, dst, port, 1)
    }

    /// Whether one datagram the router sends to the side host through the hub arrives there.
    fn router_reaches_the_side(&self) -> bool {
        let before = count(&self.side, "from-router");
        ping(&self.router, "10.77.0.1", "192.0.2.9");
        count(&self.side, "from-router") > before
    }

    /// Asserts what the exit lets out and what it does not (DESIGN.md section 8.3, row 138): the exit spoke
    /// reaches the far side, which sees the uplink's address and never a mesh source, with its TCP segment
    /// size clamped both ways; the spoke without the exit gets nothing out; the router's private address is
    /// refused at once by the hub and nothing reaches it; the router's public face answers, the known limit
    /// of ISSUES #82; and IPv6 from the exit spoke is refused at once.
    fn assert_the_exit_spoke_alone_gets_out(&self) {
        // The exit spoke reaches the far side, which sees the uplink's address and never a mesh source.
        let (hub_src, mesh_src) = (count(&self.inet, "hub-src"), count(&self.inet, "mesh-src"));
        assert_eq!(self.tcp("100.80.7.20", "203.0.113.80", 80), ["connected", "ok"]);
        assert!(count(&self.inet, "hub-src") > hub_src);
        assert_eq!(count(&self.inet, "mesh-src"), mesh_src);
        assert_eq!(mesh_src, 0);
        // The clamp: 1460 offered on each side, 1240 seen on the other, both ways.
        assert!(count(&self.inet, "syn-1240") > 0);
        assert_eq!(count(&self.inet, "syn-other"), 0);
        assert!(count(&self.phone, "synack-1240") > 0);
        assert_eq!(count(&self.phone, "synack-other"), 0);
        // The spoke without the exit: nothing leaves the hub for it.
        let hub_src = count(&self.inet, "hub-src");
        assert_eq!(self.tcp("100.80.7.21", "203.0.113.80", 80), ["timeout"]);
        assert_eq!(count(&self.inet, "hub-src"), hub_src);
        assert_eq!(count(&self.inet, "mesh-src"), 0);
        // A private address on the uplink's LAN: refused at once by the hub, and nothing reaches the router.
        let refused = count(&self.phone, "refused4");
        let started = std::time::Instant::now();
        assert_eq!(self.tcp("100.80.7.20", "10.77.0.1", 8080), ["timeout"]);
        assert!(started.elapsed() < std::time::Duration::from_millis(1500));
        assert!(count(&self.phone, "refused4") > refused);
        assert_eq!(count(&self.router, "lan-host"), 0);
        // The known limit (ISSUES #82): the router's public address is not in the blocked list and answers.
        assert_eq!(
            self.tcp("100.80.7.20", "203.0.113.254", 8081),
            ["connected", "ok"]
        );
        assert!(count(&self.router, "public-face") > 0);
        assert_eq!(count(&self.router, "mesh-src"), 0);
        // IPv6 from the exit spoke is refused at once.
        let started = std::time::Instant::now();
        assert_eq!(self.tcp("fd63:dcd:2966::14", "2001:db8:1::80", 80), ["timeout"]);
        assert!(started.elapsed() < std::time::Duration::from_millis(1500));
        assert!(count(&self.phone, "refused6") > 0);
        self.assert_no_mesh_route();
    }

    /// Asserts that the far side and the router have no route to the mesh, so a packet that leaves the hub
    /// with a mesh source would be counted there and not answered.
    fn assert_no_mesh_route(&self) {
        for (part, prefix) in [("inet", &self.inet), ("router", &self.router)] {
            assert!(no_route(prefix, "100.80.7.20"), "{part} routes the mesh");
        }
    }
}

/// The exit's lines of table `inet hopak` and the text of table `inet hopak-exit` read back from the
/// kernel as they were written, the `postrouting` chain of type `nat` included.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_exit_lines_and_the_exit_table_read_back_rule_for_rule() {
    scratch_namespace();
    let nft = hopak_host::Nft::default();
    let two = HostState::from_netmap(
        &Scene::home()
            .with_invite()
            .with_exit(STOCK, true)
            .with_exit(KIOSK, true)
            .netmap(HUB, &[STOCK, KIOSK], T0 + 60),
        FilterParams::default(),
    );
    block_on(async {
        assert_eq!(read_exit_table(&nft).await.unwrap(), NftTable::Absent);
        for state in [&exit_hub(&[]), &two] {
            nft.apply(state.filter()).await.unwrap();
            let listed = nft.list_table().await.unwrap().expect("the table is in force");
            same_rules(&listed, state.filter().as_str());
            assert_eq!(rules(&listed, "postrouting").len(), 2, "{listed}");
            assert!(
                listed.contains("\t\ttype nat hook postrouting priority srcnat; policy accept;\n"),
                "{listed}"
            );
        }
    });
    for names in [&["up0"][..], &["wlan0", "eth0.100", "up0"][..]] {
        let text = exit_table_text(&uplink_set(names));
        nft_file(&["-f"], &text);
        let listed = sh(&["nft", "list", "table", "inet", "hopak-exit"]);
        assert_eq!(rules(&listed, "forward"), rules(&text, "forward"), "{listed}");
        assert_eq!(rules(&listed, "forward").len(), 1 + names.len(), "{listed}");
    }
    block_on(async {
        assert_eq!(read_exit_table(&nft).await.unwrap(), NftTable::Present);
    });
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
}

/// Real packets through a hub whose uplink forwards nothing until the agent turns its flag on (DESIGN.md
/// sections 8.3 and 9.2, row 138): the namespace's forwarding starts at 0, so the agent owns `up0`'s flag.
/// The exit spoke reaches the far side with the uplink's address, its TCP segment size clamped both ways;
/// the spoke without the exit, the private LAN and IPv6 do not; the LAN cannot use the hub as a router
/// while the exit table stands; and when the grant goes, after a restart, for a node that is no member and
/// on a withdrawal, the flag, the table and the record go back to what they were.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn an_exit_spoke_reaches_the_internet_through_an_uplink_flag_the_agent_owns() {
    scratch_namespace();
    let world = ExitWorld::new("0");
    let up0 = uplink("up0");
    let index = ifindex("up0");
    // What the agent must leave as it is.
    let others = [
        "net.ipv4.ip_forward",
        "net.ipv4.conf.all.forwarding",
        "net.ipv4.conf.default.forwarding",
        "net.ipv4.conf.side0.forwarding",
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.up0.forwarding",
        "net.ipv6.conf.up0.force_forwarding",
    ];
    let before: Vec<String> = others.iter().map(|key| sysctl(key)).collect();
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, hopak_host::Nft::default(), &world.record());

    // Before the grant: a gateway as it was, no uplink flag, no exit table, no record.
    let plain = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(
        (plain.uplinks.as_slice(), plain.exit_table.as_slice()),
        (&[][..], &[][..])
    );
    assert_eq!(flag(), "0");
    assert_eq!(tables(), ["table inet hopak"]);
    assert_eq!(world.recorded(), None);
    assert_eq!(world.tcp("100.80.7.20", "203.0.113.80", 80), ["timeout"]);
    assert!(!world.router_reaches_the_side());
    world.assert_no_mesh_route();

    // The grant: the flag is written, recorded, and the exit table stands.
    let granted = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(granted.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(granted.exit_table, [ExitTableChange::Loaded]);
    assert_eq!(flag(), "1");
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
    assert_eq!(world.recorded(), Some(record_of(&[("up0", index)])));
    assert_eq!(host.uplinks().owned().collect::<Vec<_>>(), [up0]);
    let again = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert!(again.is_empty(), "{again:?}");

    world.assert_the_exit_spoke_alone_gets_out();

    // The LAN cannot use the hub as a router through the flag: the exit table drops it. Without the table
    // the flag alone would forward it; the next apply finds the table missing and loads it again.
    assert!(!world.router_reaches_the_side());
    sh(&["nft", "delete", "table", "inet", "hopak-exit"]);
    assert!(world.router_reaches_the_side(), "the flag alone forwards");
    let restored = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(restored.exit_table, [ExitTableChange::Loaded]);
    assert_eq!(restored.uplinks, []);
    assert!(!world.router_reaches_the_side());

    // The grant goes: the flag, the table and the exit's lines go, and the record says so.
    let gone = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(gone.uplinks, [UplinkChange::Cleared(up0)]);
    assert_eq!(gone.exit_table, [ExitTableChange::Removed]);
    assert_eq!(flag(), "0");
    assert_eq!(tables(), ["table inet hopak"]);
    let listed = sh(&["nft", "list", "table", "inet", "hopak"]);
    assert!(!listed.contains("chain postrouting"), "{listed}");
    assert_eq!(world.recorded(), Some(record_of(&[])));
    assert_eq!(world.tcp("100.80.7.20", "203.0.113.80", 80), ["timeout"]);

    // A grant turned off while the agent was stopped: the next run reads the record and clears the flag.
    runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(flag(), "1");
    drop(host);
    let mut host = host_on(&runtime, hopak_host::Nft::default(), &world.record());
    let restarted = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(restarted.uplinks, [UplinkChange::Cleared(up0)]);
    assert_eq!(restarted.exit_table, [ExitTableChange::Removed]);
    assert_eq!(flag(), "0");

    // A node that is no member clears its uplink flag and the exit table, and keeps its filter.
    runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    let cleared = runtime.block_on(host.clear_uplinks());
    assert_eq!(cleared.uplinks, [UplinkChange::Cleared(up0)]);
    assert_eq!(cleared.exit_table, [ExitTableChange::Removed]);
    assert_eq!(
        (flag().as_str(), tables()),
        ("0", vec!["table inet hopak".to_owned()])
    );

    // A withdrawal takes everything away.
    runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    let withdrawn = runtime.block_on(host.withdraw()).unwrap();
    assert_eq!(withdrawn.uplinks, [UplinkChange::Cleared(up0)]);
    assert_eq!(withdrawn.exit_table, [ExitTableChange::Removed]);
    assert_eq!(flag(), "0");
    assert_eq!(tables(), Vec::<String>::new());
    assert_eq!(world.recorded(), Some(record_of(&[])));
    assert_eq!(host.uplinks().faults().count(), 0);
    drop(host);
    let after: Vec<String> = others.iter().map(|key| sysctl(key)).collect();
    assert_eq!(after, before, "{others:?}");
    drop(world.children);
}

/// The same hub on a host whose forwarding is on everywhere, as Docker, a router's configuration or the
/// interim star leave it, and as `unshare -Urn` inherits it on a host with `ip_forward` at 1 (DESIGN.md
/// section 9.2, row 138): the agent finds `up0`'s flag on, uses it, writes and records nothing, and loads
/// no exit table; the exit works all the same, and the hub forwards for the LAN as it did without the exit,
/// under the host's own firewall. When the grant goes, the flag stays on.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn an_uplink_flag_found_on_is_used_and_left_on_and_no_exit_table_appears() {
    scratch_namespace();
    let world = ExitWorld::new("1");
    let up0 = uplink("up0");
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    assert_eq!(flag(), "1");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, hopak_host::Nft::default(), &world.record());
    assert!(
        world.router_reaches_the_side(),
        "the host forwards for its LAN on its own"
    );
    for _ in 0..2 {
        let granted = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
        assert_eq!(
            (granted.uplinks.as_slice(), granted.exit_table.as_slice()),
            (&[][..], &[][..])
        );
        assert_eq!(host.uplinks().found_on().collect::<Vec<_>>(), [up0]);
        assert_eq!(host.uplinks().owned().count(), 0);
        assert_eq!(tables(), ["table inet hopak"]);
        assert_eq!(world.recorded(), None);
        world.assert_the_exit_spoke_alone_gets_out();
        assert!(world.router_reaches_the_side(), "as without the exit");
        let gone = runtime.block_on(host.apply(&hub_state())).unwrap();
        assert_eq!(
            (gone.uplinks.as_slice(), gone.exit_table.as_slice()),
            (&[][..], &[][..])
        );
        assert_eq!(flag(), "1");
        assert_eq!(sysctl("net.ipv4.ip_forward"), "1");
        // `status` no longer names the uplink of an exit that ended.
        assert_eq!(host.uplinks().found_on().count(), 0);
        assert!(host.uplinks().is_idle());
    }
    // Nor that of a node that is no member.
    runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(host.uplinks().found_on().collect::<Vec<_>>(), [up0]);
    let gone = runtime.block_on(host.clear_uplinks());
    assert_eq!(gone.uplinks, []);
    assert_eq!(host.uplinks().found_on().count(), 0);
    assert!(host.uplinks().is_idle());
    assert_eq!(flag(), "1");
    assert_eq!(host.uplinks().faults().count(), 0);
    world.assert_no_mesh_route();
}

/// The same hub when the host turns `ip_forward` on during a grant, as Docker does when it starts
/// (DESIGN.md section 9.2, ISSUES #85): the next apply gives up the flag the agent owns, removes the exit
/// table and empties the record, so the host forwards for its LAN again as it set up; the exit goes on
/// through the flag, now found on, which stays on when the grant goes.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn an_owned_uplink_flag_is_given_up_when_the_host_turns_ip_forward_on() {
    scratch_namespace();
    let world = ExitWorld::new("0");
    let up0 = uplink("up0");
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, hopak_host::Nft::default(), &world.record());
    let granted = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(granted.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
    assert!(!world.router_reaches_the_side());

    // Docker starts: the kernel writes 1 to every interface's flag, and the exit table still drops.
    set_sysctl("net.ipv4.ip_forward", "1");
    assert_eq!(flag(), "1");
    assert!(!world.router_reaches_the_side());
    let given_up = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(given_up.uplinks, [UplinkChange::GivenUp(up0)]);
    assert_eq!(given_up.exit_table, [ExitTableChange::Removed]);
    assert_eq!(tables(), ["table inet hopak"]);
    assert_eq!(world.recorded(), Some(record_of(&[])));
    assert_eq!(host.uplinks().owned().count(), 0);
    assert_eq!(host.uplinks().found_on().collect::<Vec<_>>(), [up0]);
    assert!(
        world.router_reaches_the_side(),
        "the host's own forwarding is back"
    );
    world.assert_the_exit_spoke_alone_gets_out();
    let again = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert!(again.is_empty(), "{again:?}");

    // The grant goes: the flag is the host's now, and stays on.
    let gone = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(
        (gone.uplinks.as_slice(), gone.exit_table.as_slice()),
        (&[][..], &[][..])
    );
    assert_eq!(flag(), "1");
    assert_eq!(host.uplinks().faults().count(), 0);
    world.assert_no_mesh_route();
}

/// An `nft` that runs the real one and records, at each `nft -f`, which table the text is for, the uplink
/// flag of `up0` and whether the ownership record in its directory lists `up0`: what the order of the
/// apply's steps leaves for each load to see. It also records every other call's arguments, and refuses
/// the exit table's text, its removal, or every call, while the test says so.
struct ExitNft {
    dir: tempfile::TempDir,
}

impl ExitNft {
    const SCRIPT: &str = r#"#!/bin/sh
dir=${0%/*}
if [ "$1" = "-f" ]; then
    input=$(cat)
    case "$input" in
        *hopak-exit*) table=exit ;;
        *) table=filter ;;
    esac
    flag=$(cat /proc/sys/net/ipv4/conf/up0/forwarding 2>/dev/null || echo -)
    if grep -q '^up0 ' "$dir/uplink-forwarding" 2>/dev/null; then recorded=yes; else recorded=no; fi
    echo "$table up0=$flag recorded=$recorded" >>"$dir/writes"
    if [ -e "$dir/fail-all" ] || { [ "$table" = exit ] && [ -e "$dir/fail-exit" ]; }; then
        echo "refused by the test" >&2
        exit 1
    fi
    printf '%s\n' "$input" | nft "$@"
    exit
fi
echo "$*" >>"$dir/calls"
if [ -e "$dir/fail-all" ] \
    || { [ "$*" = "delete table inet hopak-exit" ] && [ -e "$dir/fail-delete" ]; }; then
    echo "refused by the test" >&2
    exit 1
fi
exec nft "$@"
"#;

    fn new() -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::Builder::new()
            .prefix("nft")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let script = dir.path().join("nft");
        std::fs::write(&script, Self::SCRIPT).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir }
    }

    fn nft(&self) -> hopak_host::Nft {
        hopak_host::Nft::new(self.dir.path().join("nft"))
    }

    fn record(&self) -> PathBuf {
        self.dir.path().join("uplink-forwarding")
    }

    /// Refuses the exit table's text, or stops refusing it.
    fn fail(&self, fail: bool) {
        self.mark("fail-exit", fail);
    }

    /// Refuses every call, or stops refusing them.
    fn fail_all(&self, fail: bool) {
        self.mark("fail-all", fail);
    }

    /// Refuses `nft delete table inet hopak-exit` alone, or stops refusing it.
    fn fail_delete(&self, fail: bool) {
        self.mark("fail-delete", fail);
    }

    fn mark(&self, name: &str, fail: bool) {
        let marker = self.dir.path().join(name);
        if fail {
            std::fs::write(&marker, "").unwrap();
        } else if marker.exists() {
            std::fs::remove_file(&marker).unwrap();
        }
    }

    /// The calls other than loads so far, such as `list table inet hopak`.
    fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// The loads so far, such as `exit up0=0 recorded=yes`.
    fn writes(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("writes"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// The order of an exit's first apply (DESIGN.md sections 8.3 and 9.2): the record lists the uplink and the
/// exit table names it before its flag goes from 0 to 1, and when the grant goes the flag is off before
/// the next table is written. While the exit table cannot be loaded, no flag is written and an owned one
/// goes off; the rest of the state is applied, and the next apply that can load it sets the flag.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_record_and_the_exit_table_come_before_the_flag_and_without_the_table_it_stays_off() {
    scratch_namespace();
    for key in ["all", "default"] {
        set_sysctl(&format!("net.ipv4.conf.{key}.forwarding"), "0");
    }
    create_links();
    sh(&["ip", "link", "add", "up0", "type", "dummy"]);
    let up0 = uplink("up0");
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    let nft = ExitNft::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, nft.nft(), &nft.record());
    // Without an exit, nothing of the exit's: the calls of a gateway as before, no record, no exit table.
    for _ in 0..2 {
        let plain = runtime.block_on(host.apply(&hub_state())).unwrap();
        assert_eq!(
            (plain.uplinks.as_slice(), plain.exit_table.as_slice()),
            (&[][..], &[][..])
        );
    }
    assert_eq!(nft.writes(), ["filter up0=0 recorded=no"]);
    assert_eq!(nft.calls(), ["list table inet hopak"]);
    assert!(host.uplinks().is_idle());
    assert!(!nft.record().exists());
    runtime.block_on(host.withdraw()).unwrap();
    assert_eq!(
        nft.calls().last().map(String::as_str),
        Some("delete table inet hopak")
    );
    assert_eq!(nft.calls().len(), 2);
    let exit = exit_hub(&["up0"]);
    let set = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(set.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(
        nft.writes()[1..],
        ["filter up0=0 recorded=no", "exit up0=0 recorded=yes"]
    );
    assert_eq!(flag(), "1");
    // The grant goes: the flag is cleared, and the exit table removed, before the next table is written.
    runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(
        nft.writes().last().map(String::as_str),
        Some("filter up0=0 recorded=no")
    );

    // The exit table cannot be loaded: no flag, a fault, and the record lists nothing.
    nft.fail(true);
    let refused = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(refused.uplinks, []);
    assert!(refused.filter_replaced, "the rest of the state is applied");
    assert_eq!(
        nft.writes().last().map(String::as_str),
        Some("exit up0=0 recorded=yes")
    );
    assert_eq!(flag(), "0");
    assert!(
        host.uplinks()
            .faults()
            .any(|fault| matches!(fault, UplinkFault::Table(_))),
        "{:?}",
        host.uplinks().faults().collect::<Vec<_>>()
    );
    assert_eq!(tables(), ["table inet hopak"]);
    assert_eq!(std::fs::read_to_string(nft.record()).unwrap(), record_of(&[]));
    // The grant goes while the table still cannot be loaded: the fault goes with it.
    let plain = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(plain.uplinks, []);
    assert_eq!(host.uplinks().faults().count(), 0);
    assert!(host.uplinks().is_idle());
    nft.fail(false);
    let set = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(set.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(set.exit_table, [ExitTableChange::Loaded]);
    assert_eq!(host.uplinks().faults().count(), 0);

    // Owned, then the table is removed behind the agent and cannot be loaded again: the flag goes off
    // until it can.
    sh(&["nft", "delete", "table", "inet", "hopak-exit"]);
    nft.fail(true);
    let off = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(off.uplinks, [UplinkChange::Suspended(up0)]);
    assert_eq!(flag(), "0");
    nft.fail(false);
    let on = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(on.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(flag(), "1");

    // No table of the agent's in force: the ruleset flushed behind the agent, and an `nft` that refuses
    // everything. The apply fails, and the owned flag is off until the tables are back.
    sh(&["nft", "flush", "ruleset"]);
    nft.fail_all(true);
    let error = runtime.block_on(host.apply(&exit)).unwrap_err();
    assert!(matches!(error, HostError::Filter(_)), "{error:?}");
    assert_eq!(flag(), "0");
    assert_eq!(host.uplinks().owned().count(), 0);
    // `nft` refused the exit table's removal as well, so the record still stands for that table.
    assert_eq!(
        std::fs::read_to_string(nft.record()).unwrap(),
        record_of(&[("up0", ifindex("up0"))])
    );
    nft.fail_all(false);
    let healed = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(healed.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(healed.exit_table, [ExitTableChange::Loaded]);
    assert_eq!(flag(), "1");
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
    drop(host);
}

/// A namespace for the uplink steps without packets: `hpk0`, `hpk-gw0` and the dummy uplink `up0`, all
/// starting from IPv4 forwarding at 0, so the agent owns `up0`'s flag once it sets it.
fn uplink_namespace() {
    scratch_namespace();
    for key in ["all", "default"] {
        set_sysctl(&format!("net.ipv4.conf.{key}.forwarding"), "0");
    }
    create_links();
    sh(&["ip", "link", "add", "up0", "type", "dummy"]);
}

/// A clear whose removal of the exit table `nft` refuses leaves the flag's line in the ownership record
/// (DESIGN.md sections 8.3 and 9.2): the table may still be in the ruleset, and an agent that restarts
/// before the next try must still remove it. Without the line, the restarted host would be idle and leave
/// a table that drops what enters the uplink for as long as the host runs.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn an_exit_table_that_cannot_be_removed_keeps_its_record_and_a_restart_removes_it() {
    uplink_namespace();
    let up0 = uplink("up0");
    let index = ifindex("up0");
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    let nft = ExitNft::new();
    let record = || std::fs::read_to_string(nft.record()).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, nft.nft(), &nft.record());
    let set = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(set.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(record(), record_of(&[("up0", index)]));

    // The grant goes, and `nft` refuses to delete the exit table: the flag is off, the table stays.
    nft.fail_delete(true);
    let cleared = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(cleared.uplinks, [UplinkChange::Cleared(up0)]);
    assert_eq!(cleared.exit_table, []);
    assert_eq!(flag(), "0");
    assert!(
        host.uplinks()
            .faults()
            .any(|fault| matches!(fault, UplinkFault::Table(_))),
        "{:?}",
        host.uplinks().faults().collect::<Vec<_>>()
    );
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
    assert_eq!(
        record(),
        record_of(&[("up0", index)]),
        "the record stands for the table"
    );

    // The agent restarts before the next try: the record makes it look, and the table goes.
    drop(host);
    nft.fail_delete(false);
    let mut host = host_on(&runtime, nft.nft(), &nft.record());
    assert!(!host.uplinks().is_idle());
    let restarted = runtime.block_on(host.apply(&hub_state())).unwrap();
    assert_eq!(restarted.uplinks, []);
    assert_eq!(restarted.exit_table, [ExitTableChange::Removed]);
    assert_eq!(tables(), ["table inet hopak"]);
    assert_eq!(record(), record_of(&[]));
    assert_eq!(flag(), "0");
    assert!(host.uplinks().is_idle());
    assert_eq!(host.uplinks().faults().count(), 0);
}

/// While the host's interfaces cannot be read and no table of the agent's is in force, an owned uplink
/// flag goes off by name (DESIGN.md section 9.2): here the ruleset is flushed and the host's netlink
/// connection is gone, so the apply fails at its first interface, and the flag must not stay on with
/// nothing to hold back what it lets in. A host with a connection again sets it as new.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn without_the_interfaces_or_a_table_an_owned_uplink_flag_goes_off() {
    uplink_namespace();
    let up0 = uplink("up0");
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    let nft = ExitNft::new();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut host, connection) = {
        let _entered = runtime.enter();
        let (host, connection) = LinuxHost::connect(nft.nft()).unwrap();
        (host.with_uplink_record(nft.record()), runtime.spawn(connection))
    };
    let exit = exit_hub(&["up0"]);
    let set = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(set.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(flag(), "1");

    sh(&["nft", "flush", "ruleset"]);
    // The connection's task ends, and with it every netlink request of this host.
    connection.abort();
    assert!(runtime.block_on(connection).unwrap_err().is_cancelled());
    let error = runtime.block_on(host.apply(&exit)).unwrap_err();
    assert!(
        matches!(error, HostError::Netlink { .. } | HostError::LinkMissing { .. }),
        "{error:?}"
    );
    assert_eq!(flag(), "0");
    assert_eq!(host.uplinks().owned().count(), 0);
    assert_eq!(std::fs::read_to_string(nft.record()).unwrap(), record_of(&[]));
    assert_eq!(tables(), Vec::<String>::new());
    drop(host);

    let mut host = host_on(&runtime, nft.nft(), &nft.record());
    let healed = runtime.block_on(host.apply(&exit)).unwrap();
    assert_eq!(healed.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(flag(), "1");
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
}

/// Uplinks that are not known, as when the agent's first reading of the default route after a restart
/// fails (DESIGN.md section 9.2): the flag the agent owns stays on and nothing is written or cleared, while
/// the exit table is still checked and loaded again after `nft flush ruleset`; when it cannot be, the flag
/// goes off. A reading that succeeds sets the flag again, and one that finds no default route clears it.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn while_the_uplinks_are_not_known_an_owned_flag_stays_under_its_exit_table() {
    uplink_namespace();
    let up0 = uplink("up0");
    let index = ifindex("up0");
    let flag = || sysctl("net.ipv4.conf.up0.forwarding");
    let nft = ExitNft::new();
    let record = || std::fs::read_to_string(nft.record()).unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, nft.nft(), &nft.record());
    let set = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(set.uplinks, [UplinkChange::Set(up0)]);

    // A restart, and the default route cannot be read.
    drop(host);
    let mut host = host_on(&runtime, nft.nft(), &nft.record());
    let unknown = exit_hub(&[]).with_uplinks_unknown();
    for _ in 0..2 {
        let kept = runtime.block_on(host.apply(&unknown)).unwrap();
        assert_eq!(kept.uplinks, []);
        assert_eq!(flag(), "1");
        assert_eq!(host.uplinks().owned().collect::<Vec<_>>(), [up0]);
        assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);
        assert_eq!(record(), record_of(&[("up0", index)]));
    }

    // The ruleset is flushed: both tables come back, and the flag stays on.
    sh(&["nft", "flush", "ruleset"]);
    let reloaded = runtime.block_on(host.apply(&unknown)).unwrap();
    assert!(reloaded.filter_replaced);
    assert_eq!(reloaded.exit_table, [ExitTableChange::Loaded]);
    assert_eq!(reloaded.uplinks, []);
    assert_eq!(flag(), "1");
    assert_eq!(tables(), ["table inet hopak", "table inet hopak-exit"]);

    // Flushed again, and the exit table cannot be loaded: the flag goes off.
    sh(&["nft", "flush", "ruleset"]);
    nft.fail(true);
    let off = runtime.block_on(host.apply(&unknown)).unwrap();
    assert_eq!(off.uplinks, [UplinkChange::Suspended(up0)]);
    assert_eq!(flag(), "0");
    assert_eq!(tables(), ["table inet hopak"]);
    assert_eq!(record(), record_of(&[]));
    nft.fail(false);

    // A reading succeeds: set as new. One that finds no default route: cleared, with the table.
    let again = runtime.block_on(host.apply(&exit_hub(&["up0"]))).unwrap();
    assert_eq!(again.uplinks, [UplinkChange::Set(up0)]);
    assert_eq!(flag(), "1");
    let no_route = runtime.block_on(host.apply(&exit_hub(&[]))).unwrap();
    assert_eq!(no_route.uplinks, [UplinkChange::Cleared(up0)]);
    assert_eq!(no_route.exit_table, [ExitTableChange::Removed]);
    assert_eq!(flag(), "0");
    assert_eq!(tables(), ["table inet hopak"]);
    assert_eq!(host.uplinks().faults().count(), 0);
}

/// The uplinks the agent reads (DESIGN.md section 9.2): the interfaces of the main table's IPv4 default
/// route with the lowest metric, every nexthop of a multipath one, never a second route of a higher metric,
/// one of another table, or a `hpk` device.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn the_uplinks_are_the_interfaces_of_the_default_route_with_the_lowest_metric() {
    scratch_namespace();
    for (name, net) in [
        ("up0", "192.0.2.2/25"),
        ("wifi0", "192.0.2.130/25"),
        ("mpa", "198.51.100.2/24"),
        ("mpb", "203.0.113.2/24"),
    ] {
        sh(&["ip", "link", "add", name, "type", "dummy"]);
        sh(&["ip", "link", "set", name, "up"]);
        sh(&["ip", "address", "add", net, "dev", name]);
    }
    create_link("hpk0");
    sh(&["ip", "link", "set", "hpk0", "up"]);
    sh(&["ip", "address", "add", "100.80.7.1/32", "dev", "hpk0"]);
    block_on(async {
        let (host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let read = || async { host.default_route_interfaces().await.unwrap() };
        assert_eq!(read().await, []);
        sh(&[
            "ip",
            "route",
            "add",
            "default",
            "via",
            "192.0.2.129",
            "dev",
            "wifi0",
            "metric",
            "600",
        ]);
        assert_eq!(read().await, [uplink("wifi0")]);
        sh(&["ip", "route", "add", "default", "via", "192.0.2.1", "dev", "up0"]);
        assert_eq!(read().await, [uplink("up0")], "Ethernet beside Wi-Fi");
        sh(&[
            "ip",
            "route",
            "add",
            "default",
            "via",
            "198.51.100.1",
            "dev",
            "mpa",
            "table",
            "100",
        ]);
        assert_eq!(read().await, [uplink("up0")], "another table is not read");
        sh(&["ip", "route", "del", "default", "via", "192.0.2.1", "dev", "up0"]);
        sh(&[
            "ip",
            "route",
            "add",
            "default",
            "metric",
            "100",
            "nexthop",
            "via",
            "203.0.113.1",
            "dev",
            "mpb",
            "nexthop",
            "via",
            "198.51.100.1",
            "dev",
            "mpa",
        ]);
        assert_eq!(read().await, [uplink("mpa"), uplink("mpb")]);
        sh(&["ip", "route", "add", "default", "dev", "hpk0", "metric", "50"]);
        assert_eq!(read().await, [], "the mesh device is never an uplink");
        drop(host);
        task.abort();
    });
}

/// On a kernel that refuses the gateway's forwarding flags, no uplink flag is written either (DESIGN.md
/// section 9.2): a `/proc` without `force_forwarding` stands for one older than Linux 6.17.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn no_uplink_flag_is_written_on_a_kernel_that_refuses_the_gateways_flags() {
    scratch_namespace();
    create_links();
    sh(&["ip", "link", "add", "up0", "type", "dummy"]);
    let fake = tempfile::Builder::new()
        .prefix("proc")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let put = |path: &str, value: &str| {
        let path = fake.path().join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value).unwrap();
    };
    for name in ["hpk0", "hpk-gw0", "up0"] {
        put(&format!("sys/net/ipv4/conf/{name}/forwarding"), "0\n");
        put(&format!("sys/net/ipv6/conf/{name}/disable_ipv6"), "0\n");
    }
    put("sys/net/ipv4/ip_forward", "0\n");
    put(
        "sys/kernel/random/boot_id",
        "00000000-0000-4000-8000-000000000001\n",
    );
    let record = fake.path().join("uplink-forwarding");
    block_on(async {
        let (host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let mut host = host.with_proc(Proc::new(fake.path())).with_uplink_record(&record);
        let report = host.apply(&exit_hub(&["up0"])).await.unwrap();
        assert!(host.forwarding().refused().is_some());
        assert_eq!(
            (report.uplinks.as_slice(), report.exit_table.as_slice()),
            (&[][..], &[][..])
        );
        drop(host);
        task.abort();
    });
    let up0 = std::fs::read_to_string(fake.path().join("sys/net/ipv4/conf/up0/forwarding")).unwrap();
    assert_eq!(up0, "0\n");
    assert!(!record.exists());
    assert_eq!(tables(), ["table inet hopak"]);
}

/// Elements written to `@pinned` over `nf_tables` netlink survive a non-destructive filter reload
/// (DESIGN.md section 6.4, ISSUES #32), can be refreshed and deleted idempotently, and expire after TTL.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn pinned_elements_written_over_netlink_survive_filter_reload_and_expire() {
    scratch_namespace();
    create_links();
    let nft = hopak_host::Nft::default();
    let hub = hub_state();
    let other_netmap = Scene::home()
        .with_policy("version = 1\n[[allow]]\nsrc = [\"kind:node\"]\ndst = [\"*\"]\nports = [\"tcp/22\"]\n")
        .netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let other = HostState::from_netmap(&other_netmap, FilterParams::default());
    let pinned_addr: std::net::Ipv6Addr = "fd63:dcd:2966:1002::3".parse().unwrap();

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.clone()).unwrap();
        let task = tokio::spawn(connection);

        host.apply(&hub).await.unwrap();
        host.pin_add(pinned_addr, DEFAULT_PIN_TTL).await.unwrap();
        let before = nft
            .list_set(PINNED_SET)
            .await
            .unwrap()
            .expect("pinned set exists");
        assert!(before.contains("fd63:dcd:2966:1002::3"), "{before}");
        assert!(before.contains("timeout 2s"), "{before}");

        // Non-destructive reload with a different policy must preserve `@pinned`.
        let reload = host.apply(&other).await.unwrap();
        assert!(reload.filter_replaced);
        let after = nft
            .list_set(PINNED_SET)
            .await
            .unwrap()
            .expect("pinned set survives reload");
        assert!(
            after.contains("fd63:dcd:2966:1002::3"),
            "@pinned element was wiped by reload:\n{after}"
        );

        // Refreshing an existing pin and deleting it (twice) are both idempotent.
        host.pin_add(pinned_addr, DEFAULT_PIN_TTL).await.unwrap();
        host.pin_del(pinned_addr).await.unwrap();
        host.pin_del(pinned_addr).await.unwrap();
        let cleared = nft.list_set(PINNED_SET).await.unwrap().unwrap();
        assert!(!cleared.contains("fd63:dcd:2966:1002::3"), "{cleared}");

        // Short TTL expires automatically in the kernel.
        host.pin_add(pinned_addr, std::time::Duration::from_millis(200))
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        let expired = nft.list_set(PINNED_SET).await.unwrap().unwrap();
        assert!(!expired.contains("fd63:dcd:2966:1002::3"), "{expired}");

        drop(host);
        task.abort();
    });
}

/// An exit spoke cannot reach a public prefix directly connected to the hub (`side0`, `192.0.2.0/24`) or
/// the router's public address (`203.0.113.254`) once passed via `with_exit_blocked`, while still reaching
/// the internet beyond the router (`203.0.113.80`) (ISSUES #82).
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn exit_spoke_cannot_reach_hub_connected_public_prefix_or_router_public_ip() {
    scratch_namespace();
    let world = ExitWorld::new("0");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, hopak_host::Nft::default(), &world.record());

    let mut blocked = runtime.block_on(host.connected_ipv4_prefixes()).unwrap();
    let side_net = IpNet::new("192.0.2.0".parse().unwrap(), 24).unwrap();
    assert!(blocked.contains(&side_net), "{blocked:?}");
    let router_pub = IpNet::new("203.0.113.254".parse().unwrap(), 32).unwrap();
    blocked.push(router_pub);

    let state = exit_hub(&["up0"]).with_exit_blocked(&blocked);
    runtime.block_on(host.apply(&state)).unwrap();

    // Internet beyond the router remains reachable.
    assert_eq!(world.tcp("100.80.7.20", "203.0.113.80", 80), ["connected", "ok"]);
    // Router's public face (`203.0.113.254:8081`) is refused immediately with ICMP admin-prohibited.
    let refused = count(&world.phone, "refused4");
    assert_eq!(world.tcp("100.80.7.20", "203.0.113.254", 8081), ["timeout"]);
    assert!(count(&world.phone, "refused4") > refused);
    assert_eq!(count(&world.router, "public-face"), 0);
    // Hub-connected public `side0` prefix (`192.0.2.0/24`) is also refused immediately.
    let refused = count(&world.phone, "refused4");
    assert_eq!(world.tcp("100.80.7.20", "192.0.2.9", 80), ["timeout"]);
    assert!(count(&world.phone, "refused4") > refused);

    drop(host);
    drop(world.children);
}

/// On a forwarding gateway without exit spokes (`ip_forward = 1`), mesh-source drops stand first in
/// `forward`, rejecting spoofed mesh-source packets from the LAN (ISSUES #83).
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn forwarding_gateway_without_exit_drops_mesh_source_spoofing_from_lan() {
    scratch_namespace();
    let world = ExitWorld::new("1");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut host = host_on(&runtime, hopak_host::Nft::default(), &world.record());
    runtime.block_on(host.apply(&hub_state())).unwrap();

    let listed = sh(&["nft", "list", "chain", "inet", "hopak", "forward"]);
    assert!(
        listed.contains("iifname != { \"hpk-gw0\", \"hpk0\" } ip saddr 100.80.7.0/24 drop"),
        "{listed}"
    );
    assert!(
        listed.contains("iifname != { \"hpk-gw0\", \"hpk0\" } ip6 saddr fd63:dcd:2966::/48 drop"),
        "{listed}"
    );
    drop(host);
    drop(world.children);
}

/// `LinkMonitor` yields an initial snapshot, ignores `hpk0` and `proto 87` changes, and yields a
/// deduplicated `LocalNet` when a LAN interface gains an address and default route (DESIGN.md section 6.8).
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn link_monitor_yields_deduplicated_local_net_and_ignores_hopak_and_own_routes() {
    scratch_namespace();
    let plan = Scene::home().netmap(BOX, &[], T0 + 60).address_plan();

    block_on(async {
        let (monitor, connection) = LinkMonitor::connect(Some(plan)).unwrap();
        let mut monitor = monitor.with_debounce(std::time::Duration::from_millis(50));
        let task = tokio::spawn(connection);

        let initial = monitor.next_change().await.unwrap().expect("initial snapshot");
        assert!(initial.addrs.is_empty(), "{initial:?}");
        assert!(initial.gateways.is_empty(), "{initial:?}");

        // Changes on hpk0 and proto 87 must be ignored.
        create_link("hpk0");
        sh(&["ip", "link", "set", "hpk0", "up"]);
        sh(&["ip", "address", "add", "100.80.7.3/32", "dev", "hpk0"]);
        sh(&[
            "ip",
            "route",
            "add",
            "100.80.7.0/24",
            "dev",
            "hpk0",
            "proto",
            "87",
        ]);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), monitor.next_change())
                .await
                .is_err(),
            "hpk0 and proto 87 must not emit a change"
        );

        // Bringing up a real LAN interface with address and default gateway yields a new LocalNet.
        sh(&["ip", "link", "add", "lan0", "type", "dummy"]);
        sh(&["ip", "link", "set", "lan0", "up"]);
        sh(&["ip", "address", "add", "192.0.2.10/24", "dev", "lan0"]);
        sh(&["ip", "route", "add", "default", "via", "192.0.2.1", "dev", "lan0"]);

        let updated = tokio::time::timeout(std::time::Duration::from_secs(2), monitor.next_change())
            .await
            .expect("LAN change delivered")
            .unwrap()
            .expect("snapshot present");
        assert!(
            updated
                .addrs
                .iter()
                .any(|a| a.addr == "192.0.2.10".parse::<std::net::IpAddr>().unwrap() && a.prefix_len == 24),
            "{updated:?}"
        );
        assert!(
            updated
                .gateways
                .contains(&"192.0.2.1".parse::<std::net::IpAddr>().unwrap()),
            "{updated:?}"
        );
        assert!(updated.site.is_some());

        // Deleting lan0 yields another change back to empty.
        sh(&["ip", "link", "del", "lan0"]);
        let gone = tokio::time::timeout(std::time::Duration::from_secs(2), monitor.next_change())
            .await
            .expect("LAN removal delivered")
            .unwrap()
            .expect("snapshot present");
        assert!(gone.addrs.is_empty(), "{gone:?}");
        assert!(gone.gateways.is_empty(), "{gone:?}");

        drop(monitor);
        task.abort();
    });
}

fn defense_hub_state(cfg: &DefenseFilterConfig) -> HostState {
    let netmap = Scene::home().with_invite().netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let params = FilterParams::default()
        .with_quic_port(DEFAULT_QUIC_PORT)
        .with_gw_wg_port(DEFAULT_GW_WG_PORT)
        .with_gw_quic_port(DEFAULT_GW_QUIC_PORT);
    HostState::from_netmap_with_defense(&netmap, params, Some(cfg))
}

/// Sends `count` UDP datagrams of `payload` from `src` inside `sender_ns` to `dst`.
fn send_udp_from(
    sender_ns: &[String],
    family: &str,
    src: (&str, u16),
    dst: (&str, u16),
    payload: &str,
    count: usize,
) {
    const PY: &str = concat!(
        "import socket, sys; ",
        "fam = socket.AF_INET6 if sys.argv[1] == '6' else socket.AF_INET; ",
        "s = socket.socket(fam, socket.SOCK_DGRAM); ",
        "s.bind((sys.argv[2], int(sys.argv[3]))); ",
        "data = sys.argv[6].encode(); ",
        "[s.sendto(data, (sys.argv[4], int(sys.argv[5]))) for _ in range(int(sys.argv[7]))]"
    );
    let sport = src.1.to_string();
    let dport = dst.1.to_string();
    let cnt = count.to_string();
    sh_in(
        sender_ns,
        &[
            "python3", "-c", PY, family, src.0, &sport, dst.0, &dport, payload, &cnt,
        ],
    );
}

/// Sets up a `wan0 <-> pwan0` veth pair between the hub namespace and a child sender namespace.
fn setup_defense_veth(children: &mut Children, hub_addrs: &[&str], peer_addrs: &[&str]) -> Vec<String> {
    let (peer_pid, peer_ns) = other_namespace(children);
    sh(&[
        "ip", "link", "add", "wan0", "type", "veth", "peer", "name", "pwan0", "netns", &peer_pid,
    ]);
    sh(&["ip", "link", "set", "lo", "up"]);
    sh(&["ip", "link", "set", "wan0", "up"]);
    for &addr in hub_addrs {
        let mut args = vec!["ip", "address", "add", addr, "dev", "wan0"];
        if addr.contains(':') {
            args.push("nodad");
        }
        sh(&args);
    }
    sh_in(&peer_ns, &["ip", "link", "set", "lo", "up"]);
    sh_in(&peer_ns, &["ip", "link", "set", "pwan0", "up"]);
    for &addr in peer_addrs {
        let mut args = vec!["ip", "address", "add", addr, "dev", "pwan0"];
        if addr.contains(':') {
            args.push("nodad");
        }
        sh_in(&peer_ns, &args);
    }
    peer_ns
}

/// Full dual-backend defense ruleset loads cleanly, `BanHandle` round-trips all 5 `NfSetKey` variants
/// (including 8-byte IPv4+port and 20-byte IPv6+port concat keys verified via `nft list set`), and
/// `NFT_MSG_GETOBJ` reads named counters with zero forks (§3.2, §5.1).
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn defense_ruleset_loads_ban_handle_concat_keys_and_counter_getobj() {
    scratch_namespace();
    create_links();
    let nft = hopak_host::Nft::default();
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        notrack_ports: vec![51_820, 51_821, 51_822, 51_823],
        allow_lan: false,
        ..DefenseFilterConfig::default()
    };
    let state = defense_hub_state(&cfg);

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.clone()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&state).await.unwrap();

        let probe = read_defense_host(&nft).await.unwrap();
        assert_eq!(probe.raw_chains, NftTable::Present);
        assert_eq!(probe.fib_inet, KernelSupport::Supported);

        let mut ban = BanHandle::open().unwrap();
        let ttl = std::time::Duration::from_secs(60);

        let v4: std::net::Ipv4Addr = "198.51.100.11".parse().unwrap();
        let v6: std::net::Ipv6Addr = "2001:db8:cafe:1::11".parse().unwrap();
        let v4_ep: std::net::Ipv4Addr = "198.51.100.22".parse().unwrap();
        let v6_ep: std::net::Ipv6Addr = "2001:db8:cafe:1::22".parse().unwrap();

        ban.upsert_elements(UDP_BAN_V4_SET, &[NfSetKey::Ipv4(v4)], ttl)
            .await
            .unwrap();
        ban.upsert_elements(UDP_BAN_V6_SET, &[NfSetKey::Ipv6(v6)], ttl)
            .await
            .unwrap();
        ban.upsert_elements(KNOWN_PEER_EP_V4_SET, &[NfSetKey::Ipv4Port(v4_ep, 41_928)], ttl)
            .await
            .unwrap();
        ban.upsert_elements(KNOWN_PEER_EP_V6_SET, &[NfSetKey::Ipv6Port(v6_ep, 41_929)], ttl)
            .await
            .unwrap();
        ban.upsert_elements(FLOOD_PORTS_SET, &[NfSetKey::Port(51_821)], ttl)
            .await
            .unwrap();

        // Verify exact kernel representation via `nft list set` (proving 8 B and 20 B concat alignment).
        let ban4 = nft.list_set(UDP_BAN_V4_SET).await.unwrap().unwrap();
        assert!(ban4.contains("198.51.100.11"), "{ban4}");
        let ban6 = nft.list_set(UDP_BAN_V6_SET).await.unwrap().unwrap();
        assert!(ban6.contains("2001:db8:cafe:1::11"), "{ban6}");
        let ep4 = nft.list_set(KNOWN_PEER_EP_V4_SET).await.unwrap().unwrap();
        assert!(ep4.contains("198.51.100.22 . 41928"), "{ep4}");
        let ep6 = nft.list_set(KNOWN_PEER_EP_V6_SET).await.unwrap().unwrap();
        assert!(ep6.contains("2001:db8:cafe:1::22 . 41929"), "{ep6}");
        let flood = nft.list_set(FLOOD_PORTS_SET).await.unwrap().unwrap();
        assert!(flood.contains("51821"), "{flood}");

        // Idempotent double-delete clears all 5 keys without error.
        for (set, key) in [
            (UDP_BAN_V4_SET, NfSetKey::Ipv4(v4)),
            (UDP_BAN_V6_SET, NfSetKey::Ipv6(v6)),
            (KNOWN_PEER_EP_V4_SET, NfSetKey::Ipv4Port(v4_ep, 41_928)),
            (KNOWN_PEER_EP_V6_SET, NfSetKey::Ipv6Port(v6_ep, 41_929)),
            (FLOOD_PORTS_SET, NfSetKey::Port(51_821)),
        ] {
            ban.delete_elements(set, &[key]).await.unwrap();
            ban.delete_elements(set, &[key]).await.unwrap();
        }
        assert!(
            !nft.list_set(KNOWN_PEER_EP_V4_SET)
                .await
                .unwrap()
                .unwrap()
                .contains("198.51.100.22")
        );

        // Zero-fork `NFT_MSG_GETOBJ` counter reads return present counters and skip missing ones.
        let counters = ban
            .read_counters(&[
                "defense_ban_drop_v4",
                "defense_flood_drop_51821",
                "defense_flood_drop_51822",
                "defense_nonexistent_99999",
            ])
            .await
            .unwrap();
        assert_eq!(
            counters,
            [
                ("defense_ban_drop_v4".to_owned(), 0, 0),
                ("defense_flood_drop_51821".to_owned(), 0, 0),
                ("defense_flood_drop_51822".to_owned(), 0, 0),
            ]
        );

        drop(host);
        task.abort();
    });
}

/// `raw_prerouting` drops IPv4 packets from `@udp_ban_v4` pre-conntrack (incrementing `defense_ban_drop_v4`
/// readable via `NFT_MSG_GETOBJ`), while an exact `(ip, sport)` in `@known_peer_ep_v4` bypasses cleanly.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn defense_raw_prerouting_drops_banned_v4_and_known_ep_bypasses() {
    scratch_namespace();
    create_links();
    let mut children = Children::default();
    let peer_ns = setup_defense_veth(
        &mut children,
        &["198.51.100.1/24"],
        &["198.51.100.50/24", "198.51.100.60/24"],
    );

    let nft = hopak_host::Nft::default();
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        notrack_ports: vec![51_822],
        allow_lan: false,
        ..DefenseFilterConfig::default()
    };
    let state = defense_hub_state(&cfg);

    let sock = std::net::UdpSocket::bind("198.51.100.1:51822").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(250)))
        .unwrap();

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.clone()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&state).await.unwrap();

        let mut ban = BanHandle::open().unwrap();
        let banned_ip: std::net::Ipv4Addr = "198.51.100.50".parse().unwrap();
        let known_ip: std::net::Ipv4Addr = "198.51.100.60".parse().unwrap();
        ban.install_ban(BanKey::V4(banned_ip), std::time::Duration::from_secs(60))
            .await
            .unwrap();
        ban.upsert_known_peer(
            std::net::SocketAddr::new(std::net::IpAddr::V4(known_ip), 41_900),
            std::time::Duration::from_secs(180),
            Some(std::time::Duration::from_mins(15)),
        )
        .await
        .unwrap();

        // 40-byte payload (> 32 B QUIC minimum) from banned IP must be dropped pre-conntrack.
        let payload = "0123456789abcdef0123456789abcdef01234567";
        send_udp_from(
            &peer_ns,
            "4",
            ("198.51.100.50", 40_001),
            ("198.51.100.1", 51_822),
            payload,
            5,
        );
        let mut buf = [0_u8; 128];
        assert!(sock.recv_from(&mut buf).is_err(), "banned IP must be dropped");

        let (pkts, bytes) = ban
            .read_counter("defense_ban_drop_v4")
            .await
            .unwrap()
            .expect("counter exists");
        assert_eq!(pkts, 5, "all 5 banned packets counted via NFT_MSG_GETOBJ");
        assert!(bytes > 0);

        // Known peer exact `(ip, sport)` passes cleanly.
        send_udp_from(
            &peer_ns,
            "4",
            ("198.51.100.60", 41_900),
            ("198.51.100.1", 51_822),
            payload,
            1,
        );
        let (n, from) = sock.recv_from(&mut buf).expect("known peer must pass");
        assert_eq!(n, payload.len());
        assert_eq!(from, "198.51.100.60:41900".parse().unwrap());

        drop(host);
        task.abort();
    });
    drop(children);
}

/// IPv6 `/128` ban isolates a single host without blocking `/64` neighbors, while `/64` ban blocks the
/// whole prefix EXCEPT an exact `(ip, sport)` endpoint in `@known_peer_ep_v6`.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn defense_ipv6_slash128_vs_slash64_ban_and_known_peer_ep_bypass() {
    scratch_namespace();
    create_links();
    let mut children = Children::default();
    let peer_ns = setup_defense_veth(
        &mut children,
        &["2001:db8:cafe:1::1/64"],
        &[
            "2001:db8:cafe:1::10/64",
            "2001:db8:cafe:1::20/64",
            "2001:db8:cafe:1::99/64",
        ],
    );
    let nft = hopak_host::Nft::default();
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        notrack_ports: vec![51_822],
        allow_lan: false,
        ..DefenseFilterConfig::default()
    };
    let state = defense_hub_state(&cfg);
    let sock = std::net::UdpSocket::bind("[2001:db8:cafe:1::1]:51822").unwrap();
    sock.set_read_timeout(Some(std::time::Duration::from_millis(250)))
        .unwrap();

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.clone()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&state).await.unwrap();
        let mut ban = BanHandle::open().unwrap();
        let host_bad: std::net::Ipv6Addr = "2001:db8:cafe:1::10".parse().unwrap();
        let known_peer: std::net::Ipv6Addr = "2001:db8:cafe:1::99".parse().unwrap();
        let dst = ("2001:db8:cafe:1::1", 51_822);
        let payload = "0123456789abcdef0123456789abcdef01234567";
        let mut buf = [0_u8; 128];

        // 1. `/128` ban on `::10` drops `::10` while neighbor `::20` passes cleanly.
        ban.install_ban(BanKey::V6(host_bad), std::time::Duration::from_secs(60))
            .await
            .unwrap();
        send_udp_from(&peer_ns, "6", ("2001:db8:cafe:1::10", 40_010), dst, payload, 2);
        assert!(sock.recv_from(&mut buf).is_err(), "/128 banned host must drop");
        assert_eq!(
            ban.read_counter("defense_ban_drop_v6").await.unwrap().unwrap().0,
            2
        );
        send_udp_from(&peer_ns, "6", ("2001:db8:cafe:1::20", 40_020), dst, payload, 1);
        let (_, from) = sock
            .recv_from(&mut buf)
            .expect("/64 neighbor must pass under /128 ban");
        assert_eq!(from, "[2001:db8:cafe:1::20]:40020".parse().unwrap());

        // 2. `/64` ban drops `::20`, while `(::99, 41999)` in `@known_peer_ep_v6` still bypasses.
        ban.install_ban(BanKey::v6_net(host_bad), std::time::Duration::from_secs(60))
            .await
            .unwrap();
        ban.upsert_known_peer(
            std::net::SocketAddr::new(std::net::IpAddr::V6(known_peer), 41_999),
            std::time::Duration::from_secs(180),
            None,
        )
        .await
        .unwrap();
        send_udp_from(&peer_ns, "6", ("2001:db8:cafe:1::20", 40_020), dst, payload, 3);
        assert!(sock.recv_from(&mut buf).is_err(), "/64 banned neighbor must drop");
        assert_eq!(
            ban.read_counter("defense_ban_drop_v6_net")
                .await
                .unwrap()
                .unwrap()
                .0,
            3
        );
        send_udp_from(&peer_ns, "6", ("2001:db8:cafe:1::99", 41_999), dst, payload, 1);
        let (_, from) = sock
            .recv_from(&mut buf)
            .expect("known peer endpoint inside banned /64 must still pass");
        assert_eq!(from, "[2001:db8:cafe:1::99]:41999".parse().unwrap());

        drop(host);
        task.abort();
    });
    drop(children);
}

/// Non-destructive `#32` reloads preserve `@pinned` and all live defense dynamic sets even when policy
/// and `initial_ban_ttl_s` change (`60 -> 120`, zero `EEXIST`), and switching to `Off` after a simulated
/// restart cleanly tears down `raw_prerouting`/`raw_output` and defense sets while preserving `@pinned`.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn defense_reload_preserves_dynamic_sets_and_off_tears_down_cleanly() {
    scratch_namespace();
    create_links();
    let nft = hopak_host::Nft::default();
    let state1 = defense_hub_state(&DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        initial_ban_ttl_s: 60,
        ..DefenseFilterConfig::default()
    });
    let netmap2 = Scene::home()
        .with_policy("version = 1\n[[allow]]\nsrc = [\"kind:node\"]\ndst = [\"*\"]\nports = [\"tcp/22\"]\n")
        .netmap(HUB, &[STOCK, KIOSK], T0 + 60);
    let params = FilterParams::default()
        .with_quic_port(DEFAULT_QUIC_PORT)
        .with_gw_wg_port(DEFAULT_GW_WG_PORT)
        .with_gw_quic_port(DEFAULT_GW_QUIC_PORT);
    let cfg120 = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        initial_ban_ttl_s: 120,
        ..DefenseFilterConfig::default()
    };
    let state2 = HostState::from_netmap_with_defense(&netmap2, params, Some(&cfg120));
    let state_off = HostState::from_netmap(&netmap2, params);

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.clone()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&state1).await.unwrap();
        host.pin_add(
            "fd63:dcd:2966:1002::3".parse().unwrap(),
            std::time::Duration::from_secs(30),
        )
        .await
        .unwrap();
        let mut ban = BanHandle::open().unwrap();
        ban.install_ban(
            BanKey::V4("198.51.100.88".parse().unwrap()),
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
        ban.install_ban(
            BanKey::v6_net("2001:db8:dead:beef::".parse().unwrap()),
            std::time::Duration::from_secs(60),
        )
        .await
        .unwrap();
        ban.upsert_known_peer(
            "203.0.113.15:44000".parse().unwrap(),
            std::time::Duration::from_secs(180),
            None,
        )
        .await
        .unwrap();
        ban.set_flood_port(51_821, std::time::Duration::from_secs(120))
            .await
            .unwrap();

        // Reload with new policy + `initial_ban_ttl_s = 120`: zero EEXIST and every live element survives.
        assert!(host.apply(&state2).await.unwrap().filter_replaced);
        for (set, needle) in [
            (PINNED_SET, "fd63:dcd:2966:1002::3"),
            (UDP_BAN_V4_SET, "198.51.100.88"),
            (UDP_BAN_V6_NET_SET, "2001:db8:dead:beef::"),
            (KNOWN_PEER_EP_V4_SET, "203.0.113.15 . 44000"),
            (FLOOD_PORTS_SET, "51821"),
        ] {
            let text = nft.list_set(set).await.unwrap().unwrap();
            assert!(text.contains(needle), "missing {needle} in @{set}:\n{text}");
        }
        drop(host);
        task.abort();

        // Simulated restart with `defense = off`: atomic teardown removes defense objects, keeps `@pinned`.
        let (mut restarted, connection2) = LinuxHost::connect(nft.clone()).unwrap();
        let task2 = tokio::spawn(connection2);
        restarted.apply(&state_off).await.unwrap();
        let listed = nft.list_table().await.unwrap().unwrap();
        for gone in [
            "chain raw_prerouting",
            "chain raw_output",
            "set udp_ban_v4",
            "counter defense_ban_drop_v4",
        ] {
            assert!(!listed.contains(gone), "leftover {gone}:\n{listed}");
        }
        assert!(
            nft.list_set(PINNED_SET)
                .await
                .unwrap()
                .unwrap()
                .contains("fd63:dcd:2966:1002::3"),
            "@pinned must survive enforce -> off teardown"
        );
        drop(restarted);
        task2.abort();
    });
}

/// Garbage non-WireGuard UDP flood to port `51821` trips `@udp_strict_v4` -> kernel auto-ban into
/// `@udp_ban_v4` (`defense_autoban_v4` > 0 via `NFT_MSG_GETOBJ`), and delivers an `AutobanV4` event over
/// `NflogReader` group 88 when `nfnetlink_log` is available.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn defense_wg_garbage_auto_bans_and_nflog_reader_delivers_event() {
    scratch_namespace();
    create_links();
    let mut children = Children::default();
    let peer_ns = setup_defense_veth(&mut children, &["198.51.100.1/24"], &["198.51.100.77/24"]);

    let nft = hopak_host::Nft::default();
    let cfg = DefenseFilterConfig {
        mode: DefenseMode::Enforce,
        notrack_ports: vec![51_821],
        allow_lan: false,
        ..DefenseFilterConfig::default()
    };
    let state = defense_hub_state(&cfg);

    block_on(async {
        let (mut host, connection) = LinuxHost::connect(nft.clone()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&state).await.unwrap();

        let mut nflog = match NflogReader::bind_default().await {
            Ok(reader) => Some(reader),
            Err(NflogError::Unavailable { .. }) => None,
            Err(other) => panic!("unexpected nflog bind error: {other}"),
        };

        // Send 20 garbage non-WG packets (> burst 12 on @udp_strict_v4).
        send_udp_from(
            &peer_ns,
            "4",
            ("198.51.100.77", 55_123),
            ("198.51.100.1", 51_821),
            "garbage",
            20,
        );

        let ban4 = nft.list_set(UDP_BAN_V4_SET).await.unwrap().unwrap();
        assert!(
            ban4.contains("198.51.100.77"),
            "source must be auto-banned:\n{ban4}"
        );

        let mut ban = BanHandle::open().unwrap();
        let (autoban_pkts, _) = ban.read_counter("defense_autoban_v4").await.unwrap().unwrap();
        assert!(
            autoban_pkts >= 1,
            "expected autoban counter >= 1, got {autoban_pkts}"
        );

        if host.nflog_available() == Some(true)
            && let Some(reader) = nflog.as_mut()
        {
            let events = tokio::time::timeout(std::time::Duration::from_secs(2), reader.recv_batch())
                .await
                .expect("nflog event delivered within 2s")
                .unwrap();
            assert!(
                events.iter().any(|ev| {
                    ev.kind == NflogKind::AutobanV4
                        && !ev.monitor
                        && ev.src_ip == std::net::IpAddr::V4("198.51.100.77".parse().unwrap())
                        && ev.dst_port == 51_821
                }),
                "expected AutobanV4 event for 198.51.100.77:51821, got {events:?}"
            );
        }

        drop(host);
        task.abort();
    });
    drop(children);
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    if let Some(&odd) = remainder.first() {
        sum += u32::from(odd) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

fn ipv4_icmp_echo_request(src: [u8; 4], dst: [u8; 4], id: u16, seq: u16) -> [u8; 28] {
    let mut pkt = [0_u8; 28];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&28_u16.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20] = 8; // ICMP Echo Request
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());
    let icmp_csum = internet_checksum(&pkt[20..28]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

fn assert_fd_has_nonblock_and_cloexec(fd: std::os::fd::BorrowedFd<'_>) {
    use std::os::fd::AsRawFd as _;

    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", fd.as_raw_fd())).unwrap();
    let flags_line = fdinfo
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .expect("fdinfo contains flags line")
        .trim();
    let flags = u32::from_str_radix(flags_line, 8).expect("octal fdinfo flags");
    // Linux `O_NONBLOCK` (04000) and `O_CLOEXEC` (02000000) on x86_64/aarch64.
    assert_ne!(flags & 0o0000_4000, 0, "expected O_NONBLOCK in fdinfo:\n{fdinfo}");
    assert_ne!(flags & 0o0200_0000, 0, "expected O_CLOEXEC in fdinfo:\n{fdinfo}");
}

fn read_tun_matching(
    queues: &mut [std::fs::File],
    buf: &mut [u8],
    mut matches: impl FnMut(&[u8]) -> bool,
) -> usize {
    use std::io::Read as _;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        for queue in queues.iter_mut() {
            match queue.read(buf) {
                Ok(n) if n > 0 && matches(&buf[..n]) => return n,
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => panic!("unexpected TUN read error: {err}"),
            }
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for expected packet from TUN"
        );
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn verify_single_queue_vnet_hdr() {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;

    let mut vnet_tun = open_linux_tun_with_offload("hpk-vnet0", 1420, 1).unwrap();
    assert!(vnet_tun.caps.vnet_hdr, "expected IFF_VNET_HDR on Linux kernel");
    assert!(
        !vnet_tun.caps.multi_queue,
        "single queue must not set multi_queue"
    );
    assert_eq!(vnet_tun.queues.len(), 1);
    assert_fd_has_nonblock_and_cloexec(vnet_tun.queues[0].as_fd());

    let mut scratch = [0_u8; 256];
    let idle_err = vnet_tun.queues[0].read(&mut scratch).unwrap_err();
    assert_eq!(idle_err.kind(), std::io::ErrorKind::WouldBlock);

    let link = sh(&["ip", "link", "show", "dev", "hpk-vnet0"]);
    assert!(link.contains("mtu 1420"), "expected mtu 1420:\n{link}");

    sh(&["ip", "addr", "add", "198.51.100.1/24", "dev", "hpk-vnet0"]);
    sh(&["ip", "link", "set", "hpk-vnet0", "up"]);

    // Inject a 10-byte `virtio_net_hdr` + IPv4 ICMP Echo Request and read back the kernel's
    // 10-byte `virtio_net_hdr` + IPv4 ICMP Echo Reply (ignoring link-up IPv6 RS/MLD packets).
    let icmp_req = ipv4_icmp_echo_request([198, 51, 100, 2], [198, 51, 100, 1], 0x1234, 7);
    let mut tx_frame = [0_u8; VIRTIO_NET_HDR_LEN + 28];
    tx_frame[VIRTIO_NET_HDR_LEN..].copy_from_slice(&icmp_req);
    assert_eq!(vnet_tun.queues[0].write(&tx_frame).unwrap(), tx_frame.len());

    let n = read_tun_matching(&mut vnet_tun.queues, &mut scratch, |frame| {
        frame.len() >= VIRTIO_NET_HDR_LEN + 20 && frame[VIRTIO_NET_HDR_LEN] == 0x45
    });
    assert_eq!(
        n,
        VIRTIO_NET_HDR_LEN + 28,
        "expected 10-byte vnet_hdr + 28-byte ICMP reply"
    );
    let reply = &scratch[VIRTIO_NET_HDR_LEN..n];
    assert_eq!(reply[0], 0x45);
    assert_eq!(reply[9], 1);
    assert_eq!(&reply[12..16], &[198, 51, 100, 1]);
    assert_eq!(&reply[16..20], &[198, 51, 100, 2]);
    assert_eq!(reply[20], 0, "expected ICMP Echo Reply (type 0)");
    assert_eq!(u16::from_be_bytes([reply[24], reply[25]]), 0x1234);
    assert_eq!(u16::from_be_bytes([reply[26], reply[27]]), 7);

    // Send a locally generated UDP datagram out `hpk-vnet0`: with `TUN_F_CSUM` enabled via
    // `TUNSETOFFLOAD`, the kernel populates `VIRTIO_NET_HDR_F_NEEDS_CSUM` (0x01) with
    // `csum_start = 20` (IPv4 header) and `csum_offset = 6` (UDP checksum field).
    let udp = std::net::UdpSocket::bind("198.51.100.1:0").unwrap();
    let payload = b"hopak-vnet-csum!";
    udp.send_to(payload, "198.51.100.2:50000").unwrap();
    let udp_n = read_tun_matching(&mut vnet_tun.queues, &mut scratch, |frame| {
        frame.len() >= VIRTIO_NET_HDR_LEN + 20
            && frame[VIRTIO_NET_HDR_LEN] == 0x45
            && frame[VIRTIO_NET_HDR_LEN + 9] == 17
    });
    assert_eq!(udp_n, VIRTIO_NET_HDR_LEN + 20 + 8 + payload.len());
    let vnet_hdr = &scratch[..VIRTIO_NET_HDR_LEN];
    assert_ne!(
        vnet_hdr[0] & 0x01,
        0,
        "expected VIRTIO_NET_HDR_F_NEEDS_CSUM from TUN_F_CSUM offload, hdr={vnet_hdr:02X?}"
    );
    assert_eq!(u16::from_ne_bytes([vnet_hdr[6], vnet_hdr[7]]), 20);
    assert_eq!(u16::from_ne_bytes([vnet_hdr[8], vnet_hdr[9]]), 6);
    assert_eq!(&scratch[VIRTIO_NET_HDR_LEN + 28..udp_n], payload);
}

fn verify_multi_queue_vnet_hdr() {
    use std::io::Read as _;
    use std::os::fd::AsFd as _;

    let mut scratch = [0_u8; 256];
    let mut mq_tun = open_linux_tun_with_offload("hpk-mq0", 1400, 2).unwrap();
    assert!(mq_tun.caps.vnet_hdr, "expected IFF_VNET_HDR on multi-queue TUN");
    assert!(
        mq_tun.caps.multi_queue,
        "expected IFF_MULTI_QUEUE on Linux kernel"
    );
    assert_eq!(mq_tun.queues.len(), 2);
    for queue in &mut mq_tun.queues {
        assert_fd_has_nonblock_and_cloexec(queue.as_fd());
        let err = queue.read(&mut scratch).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
    }

    let mq_link = sh(&["ip", "link", "show", "dev", "hpk-mq0"]);
    assert!(mq_link.contains("mtu 1400"), "expected mtu 1400:\n{mq_link}");

    sh(&["ip", "addr", "add", "198.51.100.10/24", "dev", "hpk-mq0"]);
    sh(&["ip", "link", "set", "hpk-mq0", "up"]);

    let mq_icmp = ipv4_icmp_echo_request([198, 51, 100, 11], [198, 51, 100, 10], 0x5678, 2);
    let mut mq_tx = [0_u8; VIRTIO_NET_HDR_LEN + 28];
    mq_tx[VIRTIO_NET_HDR_LEN..].copy_from_slice(&mq_icmp);
    assert_eq!(mq_tun.queues[0].write(&mq_tx).unwrap(), mq_tx.len());

    let mq_n = read_tun_matching(&mut mq_tun.queues, &mut scratch, |frame| {
        frame.len() >= VIRTIO_NET_HDR_LEN + 20 && frame[VIRTIO_NET_HDR_LEN] == 0x45
    });
    assert_eq!(mq_n, VIRTIO_NET_HDR_LEN + 28);
    let mq_reply = &scratch[VIRTIO_NET_HDR_LEN..mq_n];
    assert_eq!(mq_reply[20], 0, "expected ICMP Echo Reply on multi-queue TUN");
    assert_eq!(u16::from_be_bytes([mq_reply[24], mq_reply[25]]), 0x5678);
}

fn verify_plain_tun() {
    use std::os::fd::AsFd as _;

    let mut scratch = [0_u8; 256];
    let plain_fd = open_linux_tun("hpk-plain0", 1380).unwrap();
    assert_fd_has_nonblock_and_cloexec(plain_fd.as_fd());
    let mut plain_file = std::fs::File::from(plain_fd);
    let plain_link = sh(&["ip", "link", "show", "dev", "hpk-plain0"]);
    assert!(
        plain_link.contains("mtu 1380"),
        "expected mtu 1380:\n{plain_link}"
    );
    sh(&["ip", "addr", "add", "198.51.100.20/24", "dev", "hpk-plain0"]);
    sh(&["ip", "link", "set", "hpk-plain0", "up"]);

    let plain_icmp = ipv4_icmp_echo_request([198, 51, 100, 21], [198, 51, 100, 20], 0x9ABC, 3);
    assert_eq!(plain_file.write(&plain_icmp).unwrap(), plain_icmp.len());
    let plain_n = read_tun_matching(std::slice::from_mut(&mut plain_file), &mut scratch, |frame| {
        frame.len() >= 20 && frame[0] == 0x45
    });
    assert_eq!(plain_n, 28, "plain TUN must omit 10-byte virtio_net_hdr");
    assert_eq!(scratch[20], 0);
    assert_eq!(u16::from_be_bytes([scratch[24], scratch[25]]), 0x9ABC);
}

/// Real-kernel verification of `open_linux_tun_with_offload` (`IFF_VNET_HDR` + 10-byte
/// `virtio_net_hdr` v1 + `TUNSETOFFLOAD` checksum offload + `IFF_MULTI_QUEUE`) and backwards-compatible
/// `open_linux_tun` inside an unprivileged network namespace.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn linux_tun_vnet_hdr_offload_and_multi_queue() {
    scratch_namespace();
    verify_single_queue_vnet_hdr();
    verify_multi_queue_vnet_hdr();
    verify_plain_tun();
}

fn sample_edge_filter_cfg() -> hopak_host::EdgeFilterConfig {
    use std::net::{IpAddr, Ipv4Addr};

    hopak_host::EdgeFilterConfig {
        wan_if: IfName::new("wan0").unwrap(),
        lan_if: IfName::new("lan0").unwrap(),
        lan_cidr: IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 0)), 24).unwrap(),
        lan_gw_ip: Ipv4Addr::new(192, 168, 50, 1),
        wan_connected_v4: None,
        mesh4: IpNet::new(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 0)), 24).unwrap(),
        mesh6_ula: IpNet::new(IpAddr::V6("fd5e:1c2b:3a49::".parse().unwrap()), 48).unwrap(),
        outer_tunnel_ports: vec![51_821, 51_822],
        mode: hopak_core::edge::EdgeMode::Enforce,
        lan_topology: hopak_core::edge::LanTopology::Bridge,
        ipv6_mode: hopak_core::edge::Ipv6Mode::BlockLanLeak,
        enforce_dns: true,
        bypass_v4: vec![IpNet::from(Ipv4Addr::new(192, 168, 50, 20))],
        admin_v4: vec![IpNet::from(Ipv4Addr::new(192, 168, 50, 10))],
        dns_bypass_v4: Vec::new(),
        dns_bypass_v6: Vec::new(),
        modem_ui_ip: Some(Ipv4Addr::new(192, 168, 100, 1)),
        allow_lan_to_mesh: false,
        doh_v4: vec![Ipv4Addr::new(198, 51, 100, 53)],
        doh_v6: vec!["2001:db8::53".parse().unwrap()],
        threat_cidr_v4: vec![IpNet::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0)), 24).unwrap()],
        threat_cidr_v6: vec![IpNet::new(IpAddr::V6("2001:db8:dead::".parse().unwrap()), 48).unwrap()],
        emit_nflog: true,
    }
}

/// Real-kernel verification of Home Edge Shield (`table inet hopak-edge`, `EdgeNftHandle` dynamic sets
/// `@edge_fail_open_active`, `@edge_dns_via_exit`, `@edge_threat_v4`, `@edge_quarantine_v4`,
/// `NFT_MSG_GETOBJ` counters, and `rtnetlink` policy routing `table 87` + rules `1000/1050/1100/1110`)
/// inside an unprivileged network namespace.
#[test]
#[ignore = "changes a network namespace: run by crates/hopak-host/netns-test.sh"]
fn edge_shield_table_dynamic_sets_counters_and_policy_routes_work_in_kernel() {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    scratch_namespace();
    sh(&["ip", "link", "add", "wan0", "type", "dummy"]);
    sh(&["ip", "link", "add", "lan0", "type", "dummy"]);
    sh(&["ip", "link", "add", "hpk0", "type", "dummy"]);
    sh(&["ip", "link", "set", "wan0", "up"]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    sh(&["ip", "link", "set", "hpk0", "up"]);

    let script = hopak_host::render_edge_table(&sample_edge_filter_cfg());

    block_on(async {
        let (host, connection) = LinuxHost::connect(hopak_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);

        // 1. Atomic apply of table inet hopak-edge.
        let _nflog_ok = host.apply_edge_table(&script).await.unwrap();
        let listed = sh(&["nft", "list", "table", "inet", "hopak-edge"]);
        assert!(listed.contains("edge_fail_open_active"), "{listed}");
        assert!(listed.contains("edge_dns_via_exit"), "{listed}");
        assert!(listed.contains("edge_quarantine_v4"), "{listed}");

        // 2. Dynamic netlink set mutations (zero nft fork/exec) + NFT_MSG_GETOBJ counter reads.
        let mut handle = hopak_host::EdgeNftHandle::open().unwrap();
        handle.set_fail_open_gate(true).await.unwrap();
        handle.set_dns_via_exit(true).await.unwrap();
        handle
            .add_threat_v4(Ipv4Addr::new(203, 0, 113, 66), Duration::from_secs(300))
            .await
            .unwrap();
        handle
            .quarantine_v4(Ipv4Addr::new(192, 168, 50, 99), Duration::from_secs(300))
            .await
            .unwrap();

        let after_add = sh(&["nft", "list", "table", "inet", "hopak-edge"]);
        assert!(after_add.contains("203.0.113.66"), "{after_add}");
        assert!(after_add.contains("192.168.50.99"), "{after_add}");

        // Non-destructive reload MUST preserve live dynamic elements!
        let _nflog_ok2 = host.apply_edge_table(&script).await.unwrap();
        let after_reload = sh(&["nft", "list", "table", "inet", "hopak-edge"]);
        assert!(
            after_reload.contains("203.0.113.66"),
            "reload wiped threat IP: {after_reload}"
        );
        assert!(
            after_reload.contains("192.168.50.99"),
            "reload wiped quarantine: {after_reload}"
        );

        let counters = handle.read_counters().await.unwrap();
        assert_eq!(counters.exit_pass, 0);

        handle.set_fail_open_gate(false).await.unwrap();
        handle.set_dns_via_exit(false).await.unwrap();
        handle
            .unquarantine_v4(Ipv4Addr::new(192, 168, 50, 99))
            .await
            .unwrap();
        handle
            .remove_threat_v4(Ipv4Addr::new(203, 0, 113, 66))
            .await
            .unwrap();

        // 3. Policy routing table 87 + rules 1000/1050/1100/1110 across all 3 target modes.
        let lan = IfName::new("lan0").unwrap();
        let hpk0_v4_only = hopak_host::EdgeRouteTarget::Interface {
            iface: String::from("hpk0"),
            tunnel_ipv6: false,
        };
        host.apply_edge_policy_routes(lan, &hpk0_v4_only).await.unwrap();
        // Idempotent repeat reconcile keeps rules and routes intact without errors.
        host.apply_edge_policy_routes(lan, &hpk0_v4_only).await.unwrap();
        let rules = sh(&["ip", "rule", "show"]);
        assert!(rules.contains("1000:"), "{rules}");
        assert!(rules.contains("1050:"), "{rules}");
        assert!(rules.contains("1100:"), "{rules}");
        assert!(rules.contains("1110:"), "{rules}");
        let t87 = sh(&["ip", "route", "show", "table", "87"]);
        assert!(t87.contains("default dev hpk0"), "{t87}");

        // Switching to IPv6 tunnel mode updates IPv6 default route in place.
        let hpk0_dual = hopak_host::EdgeRouteTarget::Interface {
            iface: String::from("hpk0"),
            tunnel_ipv6: true,
        };
        host.apply_edge_policy_routes(lan, &hpk0_dual).await.unwrap();
        host.apply_edge_policy_routes(lan, &hpk0_dual).await.unwrap();
        let t87_v6 = sh(&["ip", "-6", "route", "show", "table", "87"]);
        assert!(t87_v6.contains("default dev hpk0"), "{t87_v6}");

        // Reconciling against a missing interface returns Err without clearing active table 87 routes.
        let missing = hopak_host::EdgeRouteTarget::Interface {
            iface: String::from("hpk-missing0"),
            tunnel_ipv6: false,
        };
        assert!(host.apply_edge_policy_routes(lan, &missing).await.is_err());
        let t87_still = sh(&["ip", "route", "show", "table", "87"]);
        assert!(t87_still.contains("default dev hpk0"), "{t87_still}");

        verify_fail_modes_ext_link_and_teardown(&host, lan).await;
        drop(host);
        task.abort();
    });
}

async fn verify_fail_modes_ext_link_and_teardown(host: &LinuxHost, lan: IfName) {
    use std::net::Ipv4Addr;

    host.apply_edge_policy_routes(lan, &hopak_host::EdgeRouteTarget::FailClosedUnreachable)
        .await
        .expect("fail closed");
    host.apply_edge_policy_routes(lan, &hopak_host::EdgeRouteTarget::FailClosedUnreachable)
        .await
        .expect("idempotent fail closed");
    assert!(sh(&["ip", "route", "show", "table", "87"]).contains("unreachable default"));

    host.apply_edge_policy_routes(lan, &hopak_host::EdgeRouteTarget::FailOpenMain)
        .await
        .expect("fail open");
    host.apply_edge_policy_routes(lan, &hopak_host::EdgeRouteTarget::FailOpenMain)
        .await
        .expect("idempotent fail open");
    assert_eq!(sh(&["ip", "route", "show", "table", "87"]).trim(), "");

    sh(&["ip", "link", "add", "hpk-ext0", "type", "dummy"]);
    let ext_v6: std::net::Ipv6Addr = "2001:db8:87::2".parse().expect("valid v6");
    host.configure_ext_link("hpk-ext0", Ipv4Addr::new(198, 51, 100, 2), Some(ext_v6))
        .await
        .expect("configure ext link");
    host.configure_ext_link("hpk-ext0", Ipv4Addr::new(198, 51, 100, 2), Some(ext_v6))
        .await
        .expect("idempotent configure ext link");
    let ext_addrs = sh(&["ip", "addr", "show", "dev", "hpk-ext0"]);
    assert!(ext_addrs.contains("198.51.100.2/32"), "{ext_addrs}");
    assert!(ext_addrs.contains("2001:db8:87::2/128"), "{ext_addrs}");
    assert!(!ext_addrs.contains("tentative"), "{ext_addrs}");
    host.delete_ext_link("hpk-ext0").await.expect("delete ext link");
    host.delete_ext_link("hpk-ext0")
        .await
        .expect("idempotent delete ext link");

    host.teardown_edge_policy_routes()
        .await
        .expect("teardown edge policy routes");
    host.teardown_edge_table().await.expect("teardown edge table");
    let tables_after = sh(&["nft", "list", "tables"]);
    assert!(!tables_after.contains("hopak-edge"), "{tables_after}");
}
