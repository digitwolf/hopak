//! The backend contract (DESIGN.md section 5.2, rows C1 to C5) and the kernel's differences, against two real
//! kernel WireGuard devices in one private network namespace. `wgm0` and `wgm-gw0` talk over loopback with
//! real handshakes. Run by `tests/run-netns.sh`, which starts the tests inside `unshare -Urn`.
//!
//! Every test refuses to run unless it is inside an unprivileged user namespace and a network namespace
//! that holds no interface but loopback and these two, so it can never touch the host's interfaces. The tests
//! share the two interface names, so they run one at a time.
#![cfg(target_os = "linux")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use wgmesh_core::{DeviceId, DeviceSpec, IpNet, PeerOp, PeerStats, WgBackend, WgError};
use wgmesh_kernel::KernelBackend;
use wgmesh_proto::WgPublicKey;
use wgmesh_trust::{Psk, WgSecretKey};

/// The tests share `wgm0` and `wgm-gw0`, so one runs at a time.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// The listen port of `wgm0`, the side called A.
const PORT_A: u16 = 40_001;
/// The listen port of `wgm-gw0`, the side called B.
const PORT_B: u16 = 40_002;
/// A's address inside the tunnel, on `wgm0`.
const INNER_A: Ipv4Addr = Ipv4Addr::new(100, 80, 7, 1);
/// B's address inside the tunnel. It is routed into `wgm0` and assigned nowhere, so a datagram to it leaves
/// through A's peer entry for B; B decrypts and counts it, then drops it.
const INNER_B: Ipv4Addr = Ipv4Addr::new(100, 80, 7, 2);
/// How long a test waits for the kernel to do something it was asked to.
const PATIENCE: Duration = Duration::from_secs(8);

fn key_a() -> WgSecretKey {
    WgSecretKey::from_bytes(&[0xA1; 32])
}

fn key_b() -> WgSecretKey {
    WgSecretKey::from_bytes(&[0xB2; 32])
}

fn endpoint(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

/// An endpoint on loopback where nothing listens.
fn nowhere() -> SocketAddr {
    endpoint(1)
}

fn host(addr: Ipv4Addr) -> IpNet {
    IpNet::from(addr)
}

fn net(text: &str) -> IpNet {
    let (addr, len) = text.split_once('/').unwrap();
    IpNet::new(addr.parse().unwrap(), len.parse().unwrap()).unwrap()
}

/// Runs one test: refuses outside a private namespace, removes what an earlier test left, brings loopback
/// up, and drives the test on a current-thread runtime like the agent's.
fn netns<F: Future<Output = ()>>(test: F) {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    refuse_outside_a_private_namespace();
    for device in [DeviceId::Mesh, DeviceId::Gateway] {
        // Absent on the first test; the outcome does not matter.
        let _ = Command::new("ip")
            .args(["link", "del", device.interface()])
            .output();
    }
    ip(&["link", "set", "lo", "up"]);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(test);
}

/// Panics unless this process is in a user namespace of its own and in a network namespace that holds
/// nothing but loopback and the two test devices.
fn refuse_outside_a_private_namespace() {
    let uid_map = std::fs::read_to_string("/proc/self/uid_map").unwrap();
    let initial = uid_map.split_whitespace().collect::<Vec<_>>() == ["0", "0", "4294967295"];
    assert!(
        !initial,
        "refusing to run in the initial user namespace: run crates/wgmesh-kernel/tests/run-netns.sh"
    );
    let dev = std::fs::read_to_string("/proc/self/net/dev").unwrap();
    let foreign: Vec<&str> = dev
        .lines()
        .skip(2)
        .filter_map(|line| line.split(':').next().map(str::trim))
        .filter(|name| !["lo", "wgm0", "wgm-gw0"].contains(name))
        .collect();
    assert!(
        foreign.is_empty(),
        "refusing to run beside the interfaces {foreign:?}: run crates/wgmesh-kernel/tests/run-netns.sh"
    );
}

/// Runs `ip` inside the namespace and insists that it succeeds.
fn ip(args: &[&str]) {
    let output = Command::new("ip").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The MTU of a link, read with `ip`.
fn mtu_of(device: DeviceId) -> u32 {
    let output = Command::new("ip")
        .args(["-o", "link", "show", device.interface()])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    let mut words = text.split_whitespace();
    words.find(|word| *word == "mtu").expect("ip prints the MTU");
    words.next().unwrap().parse().unwrap()
}

async fn open(device: DeviceId, mtu: u16, key: &WgSecretKey, port: u16) -> KernelBackend {
    let mut backend = KernelBackend::open(device).unwrap();
    let spec = DeviceSpec {
        device,
        private_key: WgSecretKey::from_bytes(key.expose_bytes()),
        listen_port: port,
        mtu,
    };
    backend.configure(&spec).await.unwrap();
    backend
}

/// Both devices, configured, each without peers, and up.
async fn pair() -> (KernelBackend, KernelBackend) {
    let a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
    let b = open(DeviceId::Gateway, 1280, &key_b(), PORT_B).await;
    ip(&["address", "add", &format!("{INNER_A}/32"), "dev", "wgm0"]);
    ip(&["link", "set", "wgm0", "up"]);
    ip(&["link", "set", "wgm-gw0", "up"]);
    ip(&["route", "add", &format!("{INNER_B}/32"), "dev", "wgm0"]);
    (a, b)
}

fn upsert(key: WgPublicKey, allowed: &[IpNet], keepalive_s: u16, initial: Option<SocketAddr>) -> PeerOp {
    PeerOp::Upsert {
        key,
        psk: None,
        allowed_ips: allowed.to_vec(),
        keepalive_s,
        initial_endpoint: initial,
    }
}

/// A's entry for B routes B's inner address; B's entry for A accepts A's.
async fn peer_up(a: &mut KernelBackend, b: &mut KernelBackend, keepalive_s: u16, b_sees_a_at: SocketAddr) {
    let to_b = upsert(
        key_b().public_key(),
        &[host(INNER_B)],
        keepalive_s,
        Some(endpoint(PORT_B)),
    );
    a.apply(&[to_b]).await.unwrap();
    let to_a = upsert(key_a().public_key(), &[host(INNER_A)], 0, Some(b_sees_a_at));
    b.apply(&[to_a]).await.unwrap();
}

async fn stats_of(backend: &mut KernelBackend, key: WgPublicKey) -> PeerStats {
    let stats = backend.snapshot().await.unwrap();
    *stats
        .iter()
        .find(|peer| peer.key == key)
        .expect("the peer is on the device")
}

/// Waits until `check` holds for the peer's stats, and returns them.
async fn until(
    what: &str,
    backend: &mut KernelBackend,
    key: WgPublicKey,
    check: impl Fn(&PeerStats) -> bool,
) -> PeerStats {
    let started = Instant::now();
    loop {
        let stats = stats_of(backend, key).await;
        if check(&stats) {
            return stats;
        }
        assert!(started.elapsed() < PATIENCE, "{what}: still {stats:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Sends one datagram from A's inner address to B's, through `wgm0`.
fn send_a_to_b(payload: usize) {
    let socket = UdpSocket::bind((INNER_A, 0)).unwrap();
    socket.send_to(&vec![0x5A; payload], (INNER_B, 9)).unwrap();
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn configure_creates_the_link_with_its_mtu_and_keeps_peers_when_run_again() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        assert_eq!(mtu_of(DeviceId::Mesh), 1360);
        let peer = key_b().public_key();
        a.apply(&[upsert(peer, &[host(INNER_B)], 0, Some(endpoint(PORT_B)))])
            .await
            .unwrap();

        // A second backend with another MTU: the link exists, its MTU follows, its peer stays.
        let mut again = open(DeviceId::Mesh, 1400, &key_a(), PORT_A).await;
        assert_eq!(mtu_of(DeviceId::Mesh), 1400);
        let stats = stats_of(&mut again, peer).await;
        assert_eq!(stats.endpoint, Some(endpoint(PORT_B)));
        assert_eq!(again.allowed_ips().await.unwrap()[&peer], [host(INNER_B)]);
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn errors_map_to_what_the_driver_acts_on() {
    netns(async {
        // No link yet: every read and write says the device is missing.
        let mut a = KernelBackend::open(DeviceId::Mesh).unwrap();
        assert_eq!(a.snapshot().await, Err(WgError::NoDevice));
        assert_eq!(
            a.apply(&[PeerOp::Remove {
                key: key_b().public_key()
            }])
            .await,
            Err(WgError::NoDevice)
        );
        // The spec of the other device is refused before anything is touched.
        let spec = DeviceSpec {
            device: DeviceId::Gateway,
            private_key: key_b(),
            listen_port: PORT_B,
            mtu: 1280,
        };
        let refused = a.configure(&spec).await;
        assert!(
            matches!(&refused, Err(WgError::Other(text)) if text.contains("wgm-gw0")),
            "{refused:?}"
        );
        // A device MTU below the IPv6 minimum is refused before the link is created.
        let small = DeviceSpec {
            device: DeviceId::Mesh,
            private_key: key_a(),
            listen_port: PORT_A,
            mtu: 1279,
        };
        let refused = a.configure(&small).await;
        assert!(
            matches!(&refused, Err(WgError::Other(text)) if text.contains("1279")),
            "{refused:?}"
        );
        assert_eq!(a.snapshot().await, Err(WgError::NoDevice));
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn c1_c3_an_authenticated_packet_moves_the_endpoint_to_its_source_and_the_snapshot_shows_it() {
    netns(async {
        let (mut a, mut b) = pair().await;
        // B believes A is where nothing listens; A's keepalive starts a handshake to B.
        peer_up(&mut a, &mut b, 1, nowhere()).await;
        let seen = until(
            "B learns A's real endpoint",
            &mut b,
            key_a().public_key(),
            |peer| peer.endpoint == Some(endpoint(PORT_A)),
        )
        .await;
        assert!(seen.handshake_age.is_some_and(|age| age < PATIENCE), "{seen:?}");
        let from_a = stats_of(&mut a, key_b().public_key()).await;
        assert_eq!(from_a.endpoint, Some(endpoint(PORT_B)));
        assert!(from_a.handshake_age.is_some(), "{from_a:?}");
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn c2_c5_set_endpoint_keeps_the_session_and_rx_bytes_rise_for_data() {
    netns(async {
        let (mut a, mut b) = pair().await;
        peer_up(&mut a, &mut b, 0, endpoint(PORT_A)).await;
        send_a_to_b(100);
        let key_of_a = key_a().public_key();
        let first = until("the first datagram arrives", &mut b, key_of_a, |p| p.rx_bytes > 0).await;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let session = stats_of(&mut a, key_b().public_key())
            .await
            .handshake_age
            .unwrap();
        assert!(session >= Duration::from_secs(1), "{session:?}");

        // Another address of B's: still B, but a new endpoint (C3 shows the written one).
        let moved = SocketAddr::from((Ipv4Addr::new(127, 0, 0, 2), PORT_B));
        a.apply(&[PeerOp::SetEndpoint {
            key: key_b().public_key(),
            endpoint: moved,
        }])
        .await
        .unwrap();
        assert_eq!(stats_of(&mut a, key_b().public_key()).await.endpoint, Some(moved));

        // C5: 200 more bytes of data arrive, and no handshake was needed for them (C2): the age of A's
        // session did not start again.
        send_a_to_b(200);
        let after = until("the second datagram arrives", &mut b, key_of_a, |p| {
            p.rx_bytes >= first.rx_bytes + 200
        })
        .await;
        let a_after = stats_of(&mut a, key_b().public_key()).await;
        assert!(
            a_after.handshake_age.unwrap() >= session,
            "{a_after:?} after {session:?}"
        );
        assert!(
            a_after.tx_bytes > 0 && after.rx_bytes > first.rx_bytes,
            "{a_after:?} {after:?}"
        );
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn c4_a_queued_packet_without_a_session_starts_a_handshake_to_the_current_endpoint() {
    netns(async {
        let (mut a, mut b) = pair().await;
        // A starts with B's endpoint where nothing listens and no keepalive, so nothing is sent.
        let to_b = upsert(key_b().public_key(), &[host(INNER_B)], 0, Some(nowhere()));
        a.apply(&[to_b]).await.unwrap();
        b.apply(&[upsert(key_a().public_key(), &[host(INNER_A)], 0, None)])
            .await
            .unwrap();
        a.apply(&[PeerOp::SetEndpoint {
            key: key_b().public_key(),
            endpoint: endpoint(PORT_B),
        }])
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let quiet = stats_of(&mut b, key_a().public_key()).await;
        assert_eq!((quiet.handshake_age, quiet.rx_bytes), (None, 0), "{quiet:?}");

        send_a_to_b(64);
        let reached = until(
            "the queued datagram arrives after a handshake",
            &mut b,
            key_a().public_key(),
            |p| p.handshake_age.is_some() && p.rx_bytes > 0,
        )
        .await;
        // B learnt where A is from the handshake (C1).
        assert_eq!(reached.endpoint, Some(endpoint(PORT_A)));
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn upsert_applies_allowed_addresses_as_a_difference_and_moves_a_prefix_between_peers() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        let x = WgSecretKey::from_bytes(&[0xC3; 32]).public_key();
        let y = WgSecretKey::from_bytes(&[0xD4; 32]).public_key();
        let p1 = net("100.80.7.10/32");
        let p2 = net("fd5a:1:2::/64");
        let p3 = net("100.80.7.11/32");
        let shared = net("100.80.7.12/32");
        a.apply(&[upsert(x, &[p1, p2, shared], 25, None)]).await.unwrap();
        assert_eq!(a.allowed_ips().await.unwrap()[&x], [p1, shared, p2]);

        // One list: Y takes `shared` from X, then X is upserted with it again and loses p2. The second upsert
        // must see that the kernel moved `shared` to Y, or X would not get it back.
        let ops = [
            upsert(y, &[shared], 0, None),
            upsert(x, &[p1, p3, shared], 25, None),
        ];
        a.apply(&ops).await.unwrap();
        let held = a.allowed_ips().await.unwrap();
        assert_eq!(held[&x], [p1, p3, shared]);
        assert_eq!(held[&y], []);

        // A keepalive-only change leaves the prefixes, and an upsert to no prefixes takes them all.
        a.apply(&[upsert(x, &[p1, p3, shared], 0, None)]).await.unwrap();
        assert_eq!(a.allowed_ips().await.unwrap()[&x], [p1, p3, shared]);
        a.apply(&[upsert(x, &[], 0, None)]).await.unwrap();
        assert_eq!(a.allowed_ips().await.unwrap()[&x], []);
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn initial_endpoint_applies_only_when_the_peer_is_created() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        let peer = key_b().public_key();
        let first = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51821));
        let second = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 1), 51821));
        a.apply(&[upsert(peer, &[host(INNER_B)], 25, Some(first))])
            .await
            .unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(first));
        a.apply(&[upsert(peer, &[host(INNER_B)], 25, Some(second))])
            .await
            .unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(first));
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn set_endpoint_if_writes_only_over_the_expected_endpoint() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        let peer = key_b().public_key();
        let current = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51821));
        let other = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 51821));
        let next = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 3), 51821));
        a.apply(&[upsert(peer, &[host(INNER_B)], 0, Some(current))])
            .await
            .unwrap();
        let wrong = PeerOp::SetEndpointIf {
            key: peer,
            expect: other,
            endpoint: next,
        };
        a.apply(&[wrong]).await.unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(current));
        let right = PeerOp::SetEndpointIf {
            key: peer,
            expect: current,
            endpoint: next,
        };
        a.apply(&[right]).await.unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(next));
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn operations_on_an_absent_peer_create_nothing_and_fail_nothing() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        let ghost = key_b().public_key();
        let somewhere = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51821));
        let ops = [
            PeerOp::SetKeepalive {
                key: ghost,
                keepalive_s: 25,
            },
            PeerOp::SetEndpoint {
                key: ghost,
                endpoint: somewhere,
            },
            PeerOp::SetEndpointIf {
                key: ghost,
                expect: somewhere,
                endpoint: somewhere,
            },
            PeerOp::Remove { key: ghost },
        ];
        // One at a time, so that no later operation can hide a peer an earlier one made.
        for op in ops {
            a.apply(std::slice::from_ref(&op)).await.unwrap();
            assert_eq!(a.snapshot().await.unwrap(), [], "after {op:?}");
        }
        // A peer that exists is removed.
        a.apply(&[upsert(ghost, &[], 0, None), PeerOp::Remove { key: ghost }])
            .await
            .unwrap();
        assert_eq!(a.snapshot().await.unwrap(), []);
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn a_psk_on_one_side_blocks_the_handshake_and_an_upsert_without_one_clears_it() {
    netns(async {
        let (mut a, mut b) = pair().await;
        let psk = Psk::from_bytes(&[0x77; 32]);
        let to_b = PeerOp::Upsert {
            key: key_b().public_key(),
            psk: Some(psk),
            allowed_ips: vec![host(INNER_B)],
            keepalive_s: 0,
            initial_endpoint: Some(endpoint(PORT_B)),
        };
        a.apply(&[to_b]).await.unwrap();
        b.apply(&[upsert(key_a().public_key(), &[host(INNER_A)], 0, None)])
            .await
            .unwrap();
        send_a_to_b(64);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(stats_of(&mut b, key_a().public_key()).await.handshake_age, None);

        // Cleared: the next retry of A's handshake, at most about 5 s later, succeeds (section 5.7).
        a.apply(&[upsert(key_b().public_key(), &[host(INNER_B)], 0, None)])
            .await
            .unwrap();
        send_a_to_b(64);
        until(
            "the handshake succeeds without the PSK",
            &mut b,
            key_a().public_key(),
            |p| p.handshake_age.is_some(),
        )
        .await;
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn a_backend_that_restarts_beside_a_live_device_changes_no_endpoint_and_keeps_the_session() {
    netns(async {
        let (mut a, mut b) = pair().await;
        // B was told A is nowhere; A's handshake moved B's entry to A's real endpoint.
        peer_up(&mut a, &mut b, 1, nowhere()).await;
        let key_of_a = key_a().public_key();
        until("B learns A's real endpoint", &mut b, key_of_a, |p| {
            p.endpoint == Some(endpoint(PORT_A))
        })
        .await;
        a.apply(&[PeerOp::SetKeepalive {
            key: key_b().public_key(),
            keepalive_s: 0,
        }])
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        let before = stats_of(&mut b, key_of_a).await;
        drop(b);

        // The agent starts again: a new backend configures the same device and upserts the same peer with
        // the endpoint its cache would give, which is stale.
        let mut b = open(DeviceId::Gateway, 1280, &key_b(), PORT_B).await;
        b.apply(&[upsert(key_of_a, &[host(INNER_A)], 0, Some(nowhere()))])
            .await
            .unwrap();
        let after = stats_of(&mut b, key_of_a).await;
        assert_eq!(after.endpoint, Some(endpoint(PORT_A)));
        assert!(
            after.handshake_age >= before.handshake_age,
            "{after:?} after {before:?}"
        );

        // The session still carries data without a new handshake.
        send_a_to_b(100);
        let carried = until("data arrives on the kept session", &mut b, key_of_a, |p| {
            p.rx_bytes >= before.rx_bytes + 100
        })
        .await;
        assert!(
            carried.handshake_age >= before.handshake_age,
            "{carried:?} after {before:?}"
        );
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn a_dump_over_many_datagrams_and_a_peer_split_between_them_read_back_whole() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        // About 34 KB of allowed addresses for one peer: more than one dump datagram holds, so the kernel
        // continues the peer in the next one.
        let big = WgSecretKey::from_bytes(&[0xE5; 32]).public_key();
        let many: Vec<IpNet> = (0..1200_u32)
            .map(|n| host(Ipv4Addr::from(0x6450_0000_u32 + n)))
            .collect();
        a.apply(&[upsert(big, &many, 0, None)]).await.unwrap();
        // And 300 more peers with a preshared key and two prefixes each.
        let small: Vec<(WgPublicKey, Vec<IpNet>)> = (0..300_u16)
            .map(|n| {
                let [hi, lo] = n.to_be_bytes();
                let key = WgSecretKey::from_bytes(
                    &[hi.wrapping_add(1), lo, 0x5C, 0x5C].repeat(8).try_into().unwrap(),
                )
                .public_key();
                (
                    key,
                    vec![
                        net(&format!("fd5a:{n:x}::/64")),
                        net(&format!("fd5b:{n:x}::1/128")),
                    ],
                )
            })
            .collect();
        let ops: Vec<PeerOp> = small
            .iter()
            .map(|(key, prefixes)| PeerOp::Upsert {
                key: *key,
                psk: Some(Psk::from_bytes(&[0x3C; 32])),
                allowed_ips: prefixes.clone(),
                keepalive_s: 0,
                initial_endpoint: None,
            })
            .collect();
        a.apply(&ops).await.unwrap();
        let held = a.allowed_ips().await.unwrap();
        assert_eq!(held.len(), 301);
        let mut sorted = many.clone();
        sorted.sort();
        assert_eq!(held[&big], sorted);
        for (key, prefixes) in &small {
            let mut prefixes = prefixes.clone();
            prefixes.sort();
            assert_eq!(&held[key], &prefixes);
        }
        assert_eq!(a.snapshot().await.unwrap().len(), 301);
        // The difference against a split peer: half of its addresses go, the rest stay.
        a.apply(&[upsert(big, &many[..600], 0, None)]).await.unwrap();
        let mut kept = many[..600].to_vec();
        kept.sort();
        assert_eq!(a.allowed_ips().await.unwrap()[&big], kept);
    });
}

#[test]
#[ignore = "needs a private network namespace: run crates/wgmesh-kernel/tests/run-netns.sh"]
fn an_ipv6_endpoint_keeps_its_scope_through_the_kernel() {
    netns(async {
        let mut a = open(DeviceId::Mesh, 1360, &key_a(), PORT_A).await;
        let peer = key_b().public_key();
        let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            51821,
            0,
            1,
        ));
        let other_scope = SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            51821,
            0,
            7,
        ));
        a.apply(&[upsert(peer, &[], 0, Some(scoped))]).await.unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(scoped));
        // `SetEndpointIf` tells two scopes of one address apart.
        let elsewhere = endpoint(40_009);
        a.apply(&[PeerOp::SetEndpointIf {
            key: peer,
            expect: other_scope,
            endpoint: elsewhere,
        }])
        .await
        .unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(scoped));
        a.apply(&[PeerOp::SetEndpointIf {
            key: peer,
            expect: scoped,
            endpoint: elsewhere,
        }])
        .await
        .unwrap();
        assert_eq!(stats_of(&mut a, peer).await.endpoint, Some(elsewhere));
    });
}
