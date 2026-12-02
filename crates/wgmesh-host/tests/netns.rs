//! The host adapter against a real kernel, inside a scratch user and network namespace.
//!
//! Every test here is ignored by default and refuses to run anywhere but in a fresh network namespace that
//! holds nothing but `lo`. `crates/wgmesh-host/netns-test.sh` runs each one in its own `unshare -Urnmpf
//! --mount-proc`: an unprivileged user namespace whose root owns a new network namespace, mount namespace
//! and `/proc`, and nothing of the host's. No test needs root or `sudo`, and none can change the host's
//! interfaces, routes, sysctls, mounts or ruleset.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};

use common::{BOX, HUB, KIOSK, NEWBOX, STOCK, Scene, T0, tunnel};
use wgmesh_core::DeviceId;
use wgmesh_host::{
    AddressChange, AgentForwarding, FilterParams, Flag, FlagChange, ForwardFlag, HostError, HostState,
    LinuxHost, NftTable, Proc, RouteChange, SysctlError, doctor, read_nft_table,
};
use wgmesh_proto::Roles;

/// Stops unless this process is in a network namespace of its own, made for the test.
fn scratch_namespace() {
    assert_eq!(
        std::env::var("WGMESH_NETNS_TEST").as_deref(),
        Ok("1"),
        "run these tests through crates/wgmesh-host/netns-test.sh, which gives each a namespace of its own"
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
    for name in ["wgm0", "wgm-gw0"] {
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
                .replace("{ \"wgm0\", \"wgm-gw0\" }", "{ \"wgm-gw0\", \"wgm0\" }")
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
    for chain in ["input", "forward", "output"] {
        let (got, wrote) = (rules(listed, chain), rules(&generated, chain));
        let differ: Vec<(&String, &String)> = got.iter().zip(&wrote).filter(|(a, b)| a != b).collect();
        assert_eq!(differ, [], "chain {chain}");
        assert_eq!(got.len(), wrote.len(), "chain {chain}");
    }
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
    ];
    let nft = wgmesh_host::Nft::default();
    block_on(async {
        for (scene, me, held) in cases {
            let netmap = scene.netmap(me, &held, T0 + 60);
            let state = HostState::from_netmap(&netmap, FilterParams::default());
            nft.check(state.filter())
                .await
                .unwrap_or_else(|error| panic!("node {me}: {error}"));
        }
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn nft_accepts_the_bootstrap_text_and_reads_it_back_rule_for_rule() {
    scratch_namespace();
    let nft = wgmesh_host::Nft::default();
    let mut ported = Scene::home();
    ported.roster.params.as_mut().unwrap().control_port = 9765;
    let state = ported.state();
    let params = state.roster().map(|roster| roster.object().params());
    let with_roster = wgmesh_host::BootstrapHost::new(
        wgmesh_proto::Ula::from_mesh_id(&common::mesh()),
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
    assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet wgmesh");
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn the_filter_is_applied_and_reads_back_rule_for_rule() {
    scratch_namespace();
    let nft = wgmesh_host::Nft::default();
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
    assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet wgmesh");
}

/// Asserts what the hub's state puts on the host: the routes with their attributes, the addresses on
/// `wgm0` without duplicate address detection, and both interfaces up.
fn assert_hub_configured() {
    let routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
    assert!(
        routes.contains("100.80.7.0/24 dev wgm0 scope link mtu 1280 advmss 1160"),
        "{routes}"
    );
    assert!(
        routes.contains("100.80.7.20 dev wgm-gw0 scope link src 100.80.7.1"),
        "{routes}"
    );
    let routes6 = sh(&["ip", "-o", "-6", "route", "show", "proto", "87"]);
    assert!(
        routes6.contains("fd63:dcd:2966::/64 dev wgm0 metric 1024 mtu 1280 advmss 1140"),
        "{routes6}"
    );
    assert!(
        routes6.contains("fd63:dcd:2966::14 dev wgm-gw0 src fd63:dcd:2966::1"),
        "{routes6}"
    );
    let addresses = sh(&["ip", "-o", "address", "show", "dev", "wgm0"]);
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
    for name in ["wgm0", "wgm-gw0"] {
        let link = sh(&["ip", "-o", "link", "show", name]);
        assert!(link.contains(",UP"), "{link}");
    }
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn the_host_is_brought_to_a_state_by_difference_and_keeps_what_is_not_ours() {
    scratch_namespace();
    create_links();
    // A route that is not ours, on our interface, and one on another interface: both must stay.
    sh(&["ip", "link", "set", "wgm0", "up"]);
    sh(&["ip", "link", "add", "lan0", "type", "dummy"]);
    sh(&["ip", "link", "set", "lan0", "up"]);
    sh(&["ip", "address", "add", "192.0.2.10/24", "dev", "lan0"]);
    sh(&[
        "ip",
        "route",
        "add",
        "198.51.100.0/24",
        "dev",
        "wgm0",
        "proto",
        "static",
    ]);
    // A link-local address, which the kernel adds to some links and which is the kernel's.
    sh(&["ip", "-6", "address", "add", "fe80::1/64", "dev", "wgm0", "nodad"]);
    let hub = hub_state();
    let the_box = HostState::from_netmap(&Scene::home().netmap(BOX, &[], T0 + 60), FilterParams::default());
    let fewer_spokes = HostState::from_netmap(
        &Scene::home().netmap(HUB, &[KIOSK], T0 + 60),
        FilterParams::default(),
    );
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);

        let first = host.apply(&hub).await.unwrap();
        // The test brought wgm0 up for its own route; the spoke device was down.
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
        assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet wgmesh");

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
        assert!(!routes.contains("wgm-gw0"), "{routes}");
        let addresses = sh(&["ip", "-o", "address", "show", "dev", "wgm0"]);
        assert!(
            addresses.contains("inet 100.80.7.3/32") && !addresses.contains("100.80.7.1/32"),
            "{addresses}"
        );

        // What is not ours is where it was.
        let link_local = sh(&["ip", "-o", "-6", "address", "show", "dev", "wgm0"]);
        assert!(link_local.contains("inet6 fe80::1/64"), "{link_local}");
        let all = sh(&["ip", "-o", "route", "show"]);
        assert!(all.contains("198.51.100.0/24 dev wgm0 proto static"), "{all}");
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        let changed = host.apply(&wider).await.unwrap();
        let replaced: Vec<String> = changed
            .routes
            .iter()
            .map(|change| format!("{change:?}"))
            .collect();
        assert_eq!(replaced.len(), 2, "{changed:?}");
        assert!(
            changed
                .routes
                .iter()
                .all(|change| matches!(change, RouteChange::Replaced(_))),
            "{changed:?}"
        );
        let routes = sh(&["ip", "-o", "route", "show", "proto", "87"]);
        assert!(
            routes.contains("100.80.7.0/24 dev wgm0 scope link mtu 1400 advmss 1280"),
            "{routes}"
        );
        let routes6 = sh(&["ip", "-o", "-6", "route", "show", "proto", "87"]);
        assert!(
            routes6.contains("fd63:dcd:2966::/64 dev wgm0 metric 1024 mtu 1400 advmss 1260"),
            "{routes6}"
        );
        drop(host);
        task.abort();
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn a_missing_interface_and_disabled_ipv6_are_named() {
    scratch_namespace();
    let hub = hub_state();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
        std::fs::write("/proc/sys/net/ipv6/conf/wgm0/disable_ipv6", "1").unwrap();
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
        std::fs::write("/proc/sys/net/ipv6/conf/wgm0/disable_ipv6", "0").unwrap();
        host.apply(&hub).await.unwrap();
        drop(host);
        task.abort();
    });
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn the_doctor_reads_the_namespace() {
    scratch_namespace();
    create_links();
    let proc = Proc::default();
    let flags = proc.forwarding(&[DeviceId::Mesh, DeviceId::Gateway]);
    assert_ne!(flags.ipv4, Flag::Missing, "{flags:?}");
    assert_eq!(flags.interfaces.len(), 2);
    let finding = doctor::forwarding(&flags, wgmesh_host::AgentForwarding::default());
    assert_ne!(finding.status, doctor::Status::Unknown, "{finding}");
    assert_eq!(proc.ipv6_disabled(DeviceId::Mesh), Flag::Off);
    let release = proc.kernel_release().unwrap();
    assert_ne!(
        doctor::kernel(&release, wgmesh_proto::Roles::NONE).status,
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
            let _ = child.kill();
            let _ = child.wait();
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
/// namespace, a second namespace that stands for the mesh behind `wgm0` (a veth pair, so no WireGuard is
/// needed) and for the LAN behind `lan0`. The policy lets the hub reach the box on TCP 2222 alone.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        "wgm0",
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
    for key in ["all", "default", "lan0", "wgm0"] {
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
    // The box answers no ARP for its LAN address on `wgm0`; the packet must still arrive there.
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
    // The table drops neighbour discovery on `wgm0`, as it would on WireGuard, which needs none.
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
            "wgm0",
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
    // Without the drop the box would answer it through `wgm0`, where the source is routed.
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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

/// The addresses on `wgm0` that are the agent's: every one but the IPv6 link-local ones.
fn our_addresses() -> Vec<String> {
    sh(&["ip", "-o", "address", "show", "dev", "wgm0"])
        .lines()
        .filter(|line| !line.contains("scope link"))
        .filter_map(|line| line.split_whitespace().nth(3).map(str::to_owned))
        .collect()
}

/// A newcomer's host through its join (DESIGN.md section 3.4, ISSUES #47): nothing, then the bootstrap
/// tunnel, then the netmap of a member that holds no record of the coordinator host yet with the tunnel's
/// needs beside it, then the netmap alone once it does.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn a_joins_states_follow_each_other_by_difference() {
    scratch_namespace();
    create_links();
    // A route that is not ours, which every state must leave alone.
    sh(&["ip", "link", "set", "wgm0", "up"]);
    sh(&[
        "ip",
        "-6",
        "route",
        "add",
        "2001:db8:7::/64",
        "dev",
        "wgm0",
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
    let nft = wgmesh_host::Nft::default();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);

        // Nothing, then the bootstrap tunnel: the own app address alone, one route to the hub's app
        // address with the app routes' MTU and TCP limit, and the tunnel's table.
        let first = host.apply(&bootstrap).await.unwrap();
        assert!(first.filter_replaced, "{first:?}");
        assert_eq!(our_addresses(), ["fd63:dcd:2966::3/128"]);
        let routes = our_routes();
        assert_eq!(routes.lines().count(), 1, "{routes}");
        assert!(
            routes.contains("fd63:dcd:2966::1 dev wgm0 metric 1024 mtu 1280 advmss 1140"),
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
            routes.contains("fd63:dcd:2966::/64 dev wgm0 metric 1024 mtu 1280 advmss 1140"),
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
    assert!(all.contains("2001:db8:7::/64 dev wgm0 proto static"), "{all}");
}

/// A newcomer whose join fails: from its tunnel to nothing of the agent's, as an agent that holds no roster
/// leaves the host (DESIGN.md section 3.4, ISSUES #47). The link stays, with what is not ours.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn a_failed_join_leaves_nothing_of_the_agents_and_a_later_apply_writes_its_table() {
    scratch_namespace();
    create_links();
    sh(&["ip", "link", "set", "wgm0", "up"]);
    sh(&[
        "ip",
        "-6",
        "route",
        "add",
        "2001:db8:7::/64",
        "dev",
        "wgm0",
        "proto",
        "static",
    ]);
    let bootstrap = HostState::bootstrap(&tunnel(NEWBOX));
    let nft = wgmesh_host::Nft::default();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
    assert!(all.contains("2001:db8:7::/64 dev wgm0 proto static"), "{all}");
    let link = sh(&["ip", "-o", "link", "show", "wgm0"]);
    assert!(link.contains(",UP"), "{link}");
}

/// Whether `wgm0` is up.
fn wgm0_up() -> bool {
    sh(&["ip", "-o", "link", "show", "wgm0"]).contains(",UP")
}

/// A first apply, as of a newcomer whose `nft` fails: while no table of the agent's is in force, the table
/// goes first, so an `nft` that cannot write it leaves `wgm0` down, as the kernel backend created it, and
/// without the tunnel's address and route (DESIGN.md section 8.3): ufw's `allow in on wgm0` would pass
/// everything to them. The same holds after a withdrawal, which leaves the link up.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn a_table_that_cannot_be_written_leaves_wgm0_down_and_without_the_tunnels_address_and_route() {
    scratch_namespace();
    create_links();
    let bootstrap = HostState::bootstrap(&tunnel(NEWBOX));
    // `false` reads nothing and fails: an `nft` that refuses every text.
    let refusing = || LinuxHost::connect(wgmesh_host::Nft::new("false")).unwrap();
    block_on(async {
        let (mut host, connection) = refusing();
        let task = tokio::spawn(connection);
        for _ in 0..2 {
            let err = host.apply(&bootstrap).await.unwrap_err();
            assert!(matches!(err, HostError::Filter(_)), "{err:?}");
            assert!(!wgm0_up(), "{}", sh(&["ip", "-o", "link", "show", "wgm0"]));
            assert_eq!(our_addresses(), Vec::<String>::new());
            assert_eq!(our_routes(), "");
        }
        drop(host);
        task.abort();

        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
        assert!(wgm0_up());
        assert_eq!(our_addresses(), Vec::<String>::new());
        assert_eq!(our_routes(), "");
        drop(host);
        task.abort();
    });
    assert_eq!(sh(&["nft", "list", "tables"]), "");
}

#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        let nft = wgmesh_host::Nft::default();
        nft.apply(HostState::bootstrap(&tunnel(NEWBOX)).filter())
            .await
            .unwrap();
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let report = host.withdraw().await.unwrap();
        assert!(report.filter_removed && report.routes.len() == 1, "{report:?}");
        assert_eq!(our_routes(), "");
        assert_eq!(nft.list_table().await.unwrap(), None);
        drop(host);
        task.abort();
    });
}

/// Starts a namespace that stands for the hub, node 1, behind `wgm0`, a veth pair (so no WireGuard is
/// needed), and for a LAN host, 192.0.2.9, behind `lan0`, and gives this namespace, the box, node 3,
/// 192.0.2.3 on `lan0`. The table drops neighbour discovery on `wgm0`, as it would on WireGuard, which needs
/// none, so the hub knows the box's link address. The command prefix that runs a program there comes
/// back; the namespace lives until `children` is dropped.
fn hub_behind_wgm0(children: &mut Children) -> Vec<String> {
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
        "wgm0",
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(state).await.unwrap();
        drop(host);
        task.abort();
    });
}

/// Real packets through the bootstrap tunnel's table (DESIGN.md section 3.4), as `tests/m2-netns.sh` case
/// 1a asks of it: this namespace is the box, a newcomer, and [`hub_behind_wgm0`] the hub and a LAN host.
/// The agent's stream to the hub's control port passes and lives on when the netmap's table replaces the
/// tunnel's; nothing else passes through `wgm0` either way, and the LAN is left to ufw.
///
/// The rule that keeps an unprivileged user's socket from the control port is not exercised: `unshare -Urn`
/// maps one user, root.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn packets_through_the_bootstrap_tunnel_reach_the_control_port_alone() {
    scratch_namespace();
    let mut children = Children::default();
    let peer = hub_behind_wgm0(&mut children);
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
        "wgm0",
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
    for key in ipv4/conf/wgm0/forwarding ipv4/conf/wgm-gw0/forwarding \
        ipv6/conf/wgm0/force_forwarding ipv6/conf/wgm-gw0/force_forwarding; do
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

    fn nft(&self) -> wgmesh_host::Nft {
        wgmesh_host::Nft::new(self.dir.path().join("nft"))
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        let (mut refusing, connection) = LinuxHost::connect(wgmesh_host::Nft::new("false")).unwrap();
        let task = tokio::spawn(connection);
        let error = refusing.apply(&hub_state()).await.unwrap_err();
        assert!(matches!(error, HostError::Filter(_)), "{error:?}");
        assert_eq!(ours(), ["0", "0", "0", "0"]);
        assert_eq!(refusing.forwarding().kept().count(), 0);
        drop(refusing);
        task.abort();

        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        let first = host.apply(&hub_state()).await.unwrap();
        assert_eq!(first.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
        assert_hub_configured();
        assert_eq!(ours(), ["1", "1", "1", "1"]);
        assert_eq!(host.forwarding().faults().count(), 0);
        let again = host.apply(&hub_state()).await.unwrap();
        assert!(again.is_empty(), "{again:?}");
        // The role goes: wgm-gw0 stays, since the kernel backend owns it, and both interfaces lose their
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
fn a_reset_behind_the_agent_is_found_set_again_and_reported() {
    scratch_namespace();
    create_links();
    block_on(async {
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
        assert_eq!(sh(&["nft", "list", "tables"]).trim(), "table inet wgmesh");
        sh(&["umount", "/proc/sys"]);
        let report = host.apply(&hub_state()).await.unwrap();
        assert_eq!(report.forwarding, [FlagChange::Set(spokes6)]);
        assert_eq!(host.forwarding().faults().count(), 0);
        drop(host);
        task.abort();

        // Right values under a read-only `/proc/sys`: a new run finds nothing to write.
        read_only_proc_sys();
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        // A flush, and wgm-gw0 gone: the apply stops at the missing interface, after it saw the table gone.
        sh(&["nft", "flush", "ruleset"]);
        sh(&["ip", "link", "del", "wgm-gw0"]);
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
        create_link("wgm-gw0");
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
/// the member's table goes in, which no longer names `wgm-gw0`'s spoke rules, and also when that table cannot
/// be written.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
        let (mut host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        let task = tokio::spawn(connection);
        host.apply(&hub_state()).await.unwrap();
        sh(&["ip", "link", "del", "wgm-gw0"]);
        create_link("wgm-gw0");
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
/// `wgm0` and which WireGuard does not have.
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
/// the hub with its spoke `phone-stock` installed; a second namespace stands for the spoke behind `wgm-gw0`
/// and a third for the box and the nas behind `wgm0` and a LAN host behind `lan0`, each joined by a veth
/// pair, so no WireGuard is needed. The policy lets the spoke reach the box by ping and on TCP 2222 alone.
/// The flags on, the spoke reaches the box as the policy says and nothing else; a reset of the flags stops
/// even that, and the next apply brings it back.
#[test]
#[ignore = "changes a network namespace: run by crates/wgmesh-host/netns-test.sh"]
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
    // The hub's interfaces: wgm-gw0 to the spoke, wgm0 to the box and the nas, lan0 to the LAN.
    for (name, mac, peer, peer_mac, pid) in [
        (
            "wgm-gw0",
            "02:00:00:00:00:01",
            "spoke0",
            "02:00:00:00:00:14",
            &spoke_pid,
        ),
        (
            "wgm0",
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
    for key in ["all", "default", "lan0", "wgm0", "wgm-gw0"] {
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
    // The box (node 3) and the nas (node 4) behind wgm0, which route the spoke's addresses to the hub, as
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
        let (host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
        runtime.spawn(connection);
        host
    };
    let first = runtime.block_on(host.apply(&state)).unwrap();
    assert_eq!(first.forwarding, GATEWAY_FLAGS.map(FlagChange::Set));
    for addr in ["100.80.7.20", "fd63:dcd:2966::14"] {
        neighbour(&here, addr, "02:00:00:00:00:14", "wgm-gw0");
    }
    for addr in ["100.80.7.3", "100.80.7.4", "fd63:dcd:2966::3", "fd63:dcd:2966::4"] {
        neighbour(&here, addr, "02:00:00:00:00:03", "wgm0");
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
    // so it leaves them on, and wgm-gw0 still carries the spoke. The forward chain names wgm-gw0 on every
    // node, so what the spoke sends towards the LAN still meets its final drop.
    let mut host = {
        let _entered = runtime.enter();
        let (host, connection) = LinuxHost::connect(wgmesh_host::Nft::default()).unwrap();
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
