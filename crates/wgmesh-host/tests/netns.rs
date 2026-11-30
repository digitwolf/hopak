//! The host adapter against a real kernel, inside a scratch user and network namespace.
//!
//! Every test here is ignored by default and refuses to run anywhere but in a fresh network namespace that
//! holds nothing but `lo`. `crates/wgmesh-host/netns-test.sh` runs each one in its own `unshare -Urn`: an
//! unprivileged user namespace whose root owns a new network namespace and nothing of the host's. No test
//! needs root or `sudo`, and none can change the host's interfaces, routes, sysctls or ruleset.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::future::Future;
use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Child, ChildStdout, Command, Stdio};

use common::{BOX, HUB, KIOSK, STOCK, Scene, T0};
use wgmesh_core::DeviceId;
use wgmesh_host::{
    AddressChange, FilterParams, Flag, HostError, HostState, LinuxHost, NftTable, Proc, RouteChange, doctor,
    read_nft_table,
};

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
        let wireguard = Command::new("ip")
            .args(["link", "add", name, "type", "wireguard"])
            .status()
            .unwrap();
        if !wireguard.success() {
            sh(&["ip", "link", "add", name, "type", "dummy"]);
        }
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
    let finding = doctor::forwarding(&flags, false);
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
