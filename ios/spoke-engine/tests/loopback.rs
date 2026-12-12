//! Two engines back to back in one process: a spoke (utun framing, as on iOS) and a stand-in hub (plain
//! framing, as a Linux TUN), each on one end of a datagram socket pair that plays its TUN, talking WireGuard
//! over UDP on loopback. Covers the handshake, data both ways over IPv4 and IPv6, the preshared key,
//! `set_endpoint`, `net_changed` (socket swap and the keepalive that makes the peer roam), sleep and wake,
//! the 2 s bound of `stop`, and a full tunnel's traffic to and from the internet beside a mesh-only spoke
//! that drops it. Keys are generated at run time.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "integration test assertions"
)]

use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hpk_spoke::config::{self, SpokeConfig};
use hpk_spoke::{Engine, Framing, NetChange, SpokeBackend, State, Status, TunnelOptions, summary};
use zeroize::Zeroizing;

const SPOKE4: Ipv4Addr = Ipv4Addr::new(100, 80, 7, 20);
const HUB4: Ipv4Addr = Ipv4Addr::new(100, 80, 7, 1);
const SPOKE6: Ipv6Addr = Ipv6Addr::new(0xfdf8, 0x261a, 0x56bb, 0, 0, 0, 0, 0x14);
const HUB6: Ipv6Addr = Ipv6Addr::new(0xfdf8, 0x261a, 0x56bb, 0, 0, 0, 0, 1);
/// A host on the internet, past the gateway of an exit device.
const FAR4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 80);
const FAR6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 0x80);

fn random_key() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    std::fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(bytes.as_mut_slice())
        .unwrap();
    Zeroizing::new(STANDARD.encode(bytes.as_slice()))
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap()
}

/// An IPv4 UDP packet with a valid header checksum (the UDP checksum is left 0, which IPv4 allows).
fn udp4(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0_u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let sum = checksum(&p[..20]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p[20..22].copy_from_slice(&40000_u16.to_be_bytes());
    p[22..24].copy_from_slice(&9_u16.to_be_bytes());
    p[24..26].copy_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    p[28..].copy_from_slice(payload);
    p
}

/// An IPv6 UDP packet (the checksum is not checked on this path).
fn udp6(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0_u8; 48 + payload.len()];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p[40..42].copy_from_slice(&40000_u16.to_be_bytes());
    p[42..44].copy_from_slice(&9_u16.to_be_bytes());
    p[44..46].copy_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    p[48..].copy_from_slice(payload);
    p
}

fn utun(packet: &[u8]) -> Vec<u8> {
    let family = if packet[0] >> 4 == 4 { 2 } else { 30 };
    [&[0, 0, 0, family][..], packet].concat()
}

/// One side: the engine and the test's end of its TUN.
struct Side {
    engine: Engine,
    tun: UnixDatagram,
}

impl Side {
    fn start(config: &SpokeConfig, endpoint: Option<SocketAddr>, framing: Framing, mode: NetChange) -> Side {
        let (engine_end, test_end) = UnixDatagram::pair().unwrap();
        test_end.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let wg_opts = TunnelOptions {
            backend: SpokeBackend::WireGuard,
            ..TunnelOptions::default()
        };
        let engine = Engine::start_with_options(
            config,
            endpoint,
            OwnedFd::from(engine_end),
            framing,
            mode,
            wg_opts,
        )
        .unwrap();
        Side {
            engine,
            tun: test_end,
        }
    }

    fn send(&self, framed: &[u8]) {
        self.tun.send(framed).unwrap();
    }

    fn recv(&self) -> Vec<u8> {
        let mut buf = [0_u8; 4096];
        let n = self
            .tun
            .recv(&mut buf)
            .expect("a packet out of the tunnel within 3 s");
        buf[..n].to_vec()
    }

    fn wait_for(&self, what: &str, done: impl Fn(&Status) -> bool) -> Status {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let status = self.engine.status();
            if done(&status) {
                return status;
            }
            assert!(Instant::now() < deadline, "{what}: {}", status.to_json());
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

struct Pair {
    spoke: Side,
    hub: Side,
}

fn configs(psk_mismatch: bool, keepalive: &str) -> (Zeroizing<String>, Zeroizing<String>, String) {
    let spoke_key = random_key();
    let hub_key = random_key();
    let psk = random_key();
    let hub_psk = if psk_mismatch {
        random_key()
    } else {
        Zeroizing::new(psk.to_string())
    };
    let public = |key: &str| {
        let text = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.1/32\n[Peer]\n\
             PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n"
        );
        summary::public_key_of(&config::parse(&text).unwrap())
            .unwrap()
            .to_string()
    };
    let spoke_public = public(&spoke_key);
    let hub_public = public(&hub_key);
    // The endpoint line is filled in by the caller once the hub's port is known.
    let spoke = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = {SPOKE4}/32, {SPOKE6}/128\nMTU = 1280\n\n[Peer]\n\
         PublicKey = {hub_public}\nPresharedKey = {}\nEndpoint = ENDPOINT\n\
         AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64\n{keepalive}",
        spoke_key.as_str(),
        psk.as_str()
    ));
    let hub = Zeroizing::new(format!(
        "[Interface]\nPrivateKey = {}\nAddress = {HUB4}/32\n[Peer]\nPublicKey = {spoke_public}\n\
         PresharedKey = {}\nAllowedIPs = {SPOKE4}/32, {SPOKE6}/128\n",
        hub_key.as_str(),
        hub_psk.as_str()
    ));
    (spoke, hub, hub_public)
}

fn pair(psk_mismatch: bool, mode: NetChange) -> Pair {
    let (spoke_text, hub_text, _) = configs(psk_mismatch, "PersistentKeepalive = 25\n");
    let hub_config = config::parse(&hub_text).unwrap();
    let hub = Side::start(&hub_config, None, Framing::Plain, mode);
    let port = hub.engine.status().local_port.unwrap();
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let spoke_text = Zeroizing::new(spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let spoke_config = config::parse(&spoke_text).unwrap();
    let spoke = Side::start(&spoke_config, Some(endpoint), Framing::Utun, mode);
    Pair { spoke, hub }
}

fn exchange(pair: &Pair, tag: &[u8]) {
    // Spoke to hub, IPv4: utun framing in, plain out.
    let out = udp4(SPOKE4, HUB4, tag);
    pair.spoke.send(&utun(&out));
    assert_eq!(pair.hub.recv(), out, "IPv4 spoke to hub");
    // Hub to spoke, IPv4: plain in, utun framing out.
    let back = udp4(HUB4, SPOKE4, tag);
    pair.hub.send(&back);
    assert_eq!(pair.spoke.recv(), utun(&back), "IPv4 hub to spoke");
    // And IPv6 both ways.
    let out6 = udp6(SPOKE6, HUB6, tag);
    pair.spoke.send(&utun(&out6));
    assert_eq!(pair.hub.recv(), out6, "IPv6 spoke to hub");
    let back6 = udp6(HUB6, SPOKE6, tag);
    pair.hub.send(&back6);
    assert_eq!(pair.spoke.recv(), utun(&back6), "IPv6 hub to spoke");
}

fn stop_within_2s(side: &Side) {
    let start = Instant::now();
    side.engine.stop();
    let took = start.elapsed();
    assert!(took < Duration::from_secs(2), "stop took {took:?}");
    assert_eq!(side.engine.status().state, State::Stopped);
    // The engine's duplicate of the descriptor is closed: the other end of the pair has no peer any more.
    let err = side.tun.send(b"after stop").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ECONNREFUSED), "{err}");
}

#[test]
fn handshake_data_endpoint_network_change_sleep_wake_and_stop() {
    let pair = pair(false, NetChange::SwapSocket);

    // The keepalive starts the handshake at once; nothing has to be sent first.
    let status = pair.spoke.wait_for("handshake", |s| s.handshake_age_s.is_some());
    assert_eq!(status.state, State::Running);
    let hub_status = pair
        .hub
        .wait_for("hub learns the spoke", |s| s.endpoint.is_some());
    let first_port = pair.spoke.engine.status().local_port.unwrap();
    assert_eq!(
        hub_status.endpoint.unwrap(),
        SocketAddr::from((Ipv4Addr::LOCALHOST, first_port))
    );
    exchange(&pair, b"first");
    let counted = pair.spoke.engine.status();
    assert!(
        counted.rx_bytes > 0 && counted.tx_bytes > 0,
        "{}",
        counted.to_json()
    );
    assert!(counted.to_json().contains("\"state\":\"running\""));

    // A network change swaps the socket; the keepalive it triggers moves the hub to the new source without
    // any data, and the session survives.
    pair.spoke.engine.net_changed().unwrap();
    let swapped = pair
        .spoke
        .wait_for("new socket", |s| s.local_port.is_some_and(|p| p != first_port));
    let new_port = swapped.local_port.unwrap();
    pair.hub.wait_for("hub roams to the new socket", |s| {
        s.endpoint.is_some_and(|e| e.port() == new_port)
    });
    exchange(&pair, b"after the swap");

    // A new endpoint (here the hub's IPv6 loopback) is used at once and the hub roams to the IPv6 source.
    let hub_port = pair.hub.engine.status().local_port.unwrap();
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, hub_port));
    pair.spoke.engine.set_endpoint(v6).unwrap();
    pair.spoke.wait_for("endpoint set", |s| s.endpoint == Some(v6));
    pair.hub
        .wait_for("hub roams to IPv6", |s| s.endpoint.is_some_and(|e| e.is_ipv6()));
    exchange(&pair, b"over IPv6");

    // Sleep closes the socket and suspends; wake binds again and makes a fresh handshake.
    let start = Instant::now();
    pair.spoke.engine.sleep().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    let asleep = pair.spoke.engine.status();
    assert_eq!(asleep.state, State::Suspended);
    assert_eq!(asleep.local_port, None);
    pair.spoke.engine.wake().unwrap();
    pair.spoke.wait_for("awake", |s| {
        s.state == State::Running && s.handshake_age_s == Some(0)
    });
    exchange(&pair, b"after the wake");

    stop_within_2s(&pair.spoke);
    stop_within_2s(&pair.hub);
}

#[test]
fn suspend_and_resume_on_a_network_change() {
    let pair = pair(false, NetChange::SuspendResume);
    pair.spoke.wait_for("handshake", |s| s.handshake_age_s.is_some());
    exchange(&pair, b"before");
    let first_port = pair.spoke.engine.status().local_port.unwrap();
    pair.spoke.engine.net_changed().unwrap();
    pair.spoke
        .wait_for("resumed", |s| s.state == State::Running && s.local_port.is_some());
    exchange(&pair, b"after");
    // The remembered port is asked for again; either it or a fresh one is fine.
    let port = pair.spoke.engine.status().local_port.unwrap();
    assert!(port == first_port || port != 0);
    stop_within_2s(&pair.spoke);
    stop_within_2s(&pair.hub);
}

#[cfg(feature = "backend-gotatun")]
#[test]
fn a_wrong_preshared_key_never_completes_a_handshake() {
    let pair = pair(true, NetChange::SwapSocket);
    let out = udp4(SPOKE4, HUB4, b"blocked");
    pair.spoke.send(&utun(&out));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(pair.spoke.engine.status().handshake_age_s, None);
    // GotaTun counts a responder's session from the moment it sends its response, before the initiator
    // has confirmed it, so the hub's side shows a handshake age although no session works. The status
    // documents that; the data below shows the truth.
    let hub = pair.hub.engine.status();
    assert_eq!(hub.state, State::Running);
    pair.hub
        .tun
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buf = [0_u8; 2048];
    assert!(
        pair.hub.tun.recv(&mut buf).is_err(),
        "nothing passes without a session"
    );
    stop_within_2s(&pair.spoke);
    stop_within_2s(&pair.hub);
}

#[test]
fn without_a_keepalive_the_first_packet_starts_the_handshake_and_is_delivered() {
    // DESIGN.md section 5.2 contract C4: a packet queued without a session starts a handshake, and the
    // packet itself arrives once the session is up.
    let (spoke_text, hub_text, _) = configs(false, "");
    let hub = Side::start(
        &config::parse(&hub_text).unwrap(),
        None,
        Framing::Plain,
        NetChange::SwapSocket,
    );
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, hub.engine.status().local_port.unwrap()));
    let spoke_text = Zeroizing::new(spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let spoke = Side::start(
        &config::parse(&spoke_text).unwrap(),
        Some(endpoint),
        Framing::Utun,
        NetChange::SwapSocket,
    );
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(
        spoke.engine.status().handshake_age_s,
        None,
        "no keepalive, no traffic: no handshake"
    );
    let out = udp4(SPOKE4, HUB4, b"queued");
    spoke.send(&utun(&out));
    assert_eq!(hub.recv(), out);
    stop_within_2s(&spoke);
    stop_within_2s(&hub);
}

#[test]
fn a_config_without_a_private_key_does_not_start() {
    let text = "[Interface]\nAddress = 100.80.7.20/32\n[Peer]\n\
                PublicKey = AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nAllowedIPs = 100.80.7.0/24\n";
    let (engine_end, _test_end) = UnixDatagram::pair().unwrap();
    let err = Engine::start(
        &config::parse(text).unwrap(),
        None,
        OwnedFd::from(engine_end),
        Framing::Plain,
    )
    .unwrap_err();
    assert!(matches!(err, hpk_spoke::EngineError::MissingPrivateKey), "{err}");
}

/// A hub and a spoke whose text `edit` makes from the mesh-only one, after their handshake.
fn pair_with(edit: impl Fn(&str) -> String) -> Pair {
    let (spoke_text, hub_text, _) = configs(false, "PersistentKeepalive = 25\n");
    let hub = Side::start(
        &config::parse(&hub_text).unwrap(),
        None,
        Framing::Plain,
        NetChange::SwapSocket,
    );
    let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, hub.engine.status().local_port.unwrap()));
    let edited = Zeroizing::new(edit(&spoke_text));
    let spoke_text = Zeroizing::new(edited.replace("ENDPOINT", &endpoint.to_string()));
    let spoke = Side::start(
        &config::parse(&spoke_text).unwrap(),
        Some(endpoint),
        Framing::Utun,
        NetChange::SwapSocket,
    );
    spoke.wait_for("handshake", |s| s.handshake_age_s.is_some());
    Pair { spoke, hub }
}

/// The exit form of a spoke text (DESIGN.md section 9.1): both default routes after the mesh prefixes, and
/// a resolver.
fn full_tunnel(text: &str) -> String {
    let mesh = "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64\n";
    assert!(text.contains(mesh) && text.contains("MTU = 1280\n"));
    text.replacen(
        mesh,
        "AllowedIPs = 100.80.7.0/24, fdf8:261a:56bb::/64, 0.0.0.0/0, ::/0\n",
        1,
    )
    .replacen("MTU = 1280\n", "DNS = 203.0.113.53\nMTU = 1280\n", 1)
}

/// Nothing comes out of `side`'s tunnel within 300 ms. A late packet still fails the test: the `exchange`
/// that follows each use would receive it instead of its own.
fn assert_nothing_out(side: &Side, what: &str) {
    side.tun
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut buf = [0_u8; 2048];
    let got = side.tun.recv(&mut buf).map(|n| buf[..n].to_vec());
    side.tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    assert!(got.is_err(), "{what}: {got:?}");
}

#[test]
fn a_full_tunnel_carries_the_internet_both_ways_and_a_mesh_only_spoke_drops_it() {
    // DESIGN.md row 138: with 0.0.0.0/0 and ::/0 the spoke sends every destination to its gateway and takes
    // the replies from every source, IPv6 too (the gateway refuses that, so it does not leave the tunnel).
    let full = pair_with(full_tunnel);
    exchange(&full, b"mesh");
    let out = udp4(SPOKE4, FAR4, b"to the internet");
    full.spoke.send(&utun(&out));
    assert_eq!(full.hub.recv(), out, "IPv4 to the internet reaches the gateway");
    let back = udp4(FAR4, SPOKE4, b"from the internet");
    full.hub.send(&back);
    assert_eq!(
        full.spoke.recv(),
        utun(&back),
        "the reply from the internet arrives"
    );
    let out6 = udp6(SPOKE6, FAR6, b"to the internet");
    full.spoke.send(&utun(&out6));
    assert_eq!(full.hub.recv(), out6, "IPv6 to the internet reaches the gateway");
    let back6 = udp6(FAR6, SPOKE6, b"from the internet");
    full.hub.send(&back6);
    assert_eq!(
        full.spoke.recv(),
        utun(&back6),
        "an IPv6 packet from the internet arrives"
    );
    stop_within_2s(&full.spoke);
    stop_within_2s(&full.hub);

    // The control: a mesh-only spoke routes nothing else into its tunnel, and its cryptokey routing drops
    // a packet from the internet that its gateway sends, while the session works before and after.
    let mesh = pair_with(str::to_owned);
    exchange(&mesh, b"before");
    mesh.spoke.send(&utun(&udp4(SPOKE4, FAR4, b"no route")));
    assert_nothing_out(&mesh.hub, "a mesh-only spoke sent a packet for the internet");
    mesh.hub.send(&udp4(FAR4, SPOKE4, b"not from the mesh"));
    assert_nothing_out(
        &mesh.spoke,
        "a mesh-only spoke took an IPv4 packet from the internet",
    );
    mesh.hub.send(&udp6(FAR6, SPOKE6, b"not from the mesh"));
    assert_nothing_out(
        &mesh.spoke,
        "a mesh-only spoke took an IPv6 packet from the internet",
    );
    exchange(&mesh, b"after");
    stop_within_2s(&mesh.spoke);
    stop_within_2s(&mesh.hub);
}

#[cfg(feature = "backend-quinn")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end SelfIssued PQC handshake, roam, sleep, wake, and stop scenario"
)]
fn quinn_self_issued_cnsa2_handshake_data_roam_endpoint_sleep_wake_and_stop() {
    use hopak_proto::WgPublicKey;
    use hopak_quinn::{QuicIdentitySeed, QuicSpkiCommit, derive_participant_spki_from_seed};
    use hopak_trust::WgSecretKey;
    use hpk_spoke::options::{CertMode, PqKem, PqSig};
    use hpk_spoke::{SpokeBackend, TunnelOptions};

    let (spoke_text, hub_text, _) = configs(false, "PersistentKeepalive = 25\n");
    let hub_cfg = config::parse(&hub_text).unwrap();
    let spoke_cfg_template = config::parse(&spoke_text.replace("ENDPOINT", "127.0.0.1:51822")).unwrap();
    let hub_sk = WgSecretKey::from_bytes(hub_cfg.private_key().unwrap().expose());
    let spoke_sk = WgSecretKey::from_bytes(spoke_cfg_template.private_key().unwrap().expose());
    let hub_seed = Zeroizing::new([0x31_u8; 32]);
    let spoke_seed = Zeroizing::new([0x32_u8; 32]);
    let hub_spki = derive_participant_spki_from_seed(
        &QuicIdentitySeed::from_bytes(&hub_seed),
        WgPublicKey::from_bytes(*hub_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let spoke_spki = derive_participant_spki_from_seed(
        &QuicIdentitySeed::from_bytes(&spoke_seed),
        WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let hub_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        quic_identity_seed: Some(hub_seed),
        peer_spki_commit: Some(*QuicSpkiCommit::compute(&spoke_spki).as_bytes()),
        ..TunnelOptions::default()
    };
    let spoke_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        quic_identity_seed: Some(spoke_seed),
        peer_spki_commit: Some(*QuicSpkiCommit::compute(&hub_spki).as_bytes()),
        ..TunnelOptions::default()
    };

    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hub = Side {
        engine: Engine::start_with_options(
            &hub_cfg,
            None,
            OwnedFd::from(hub_end),
            Framing::Plain,
            NetChange::SwapSocket,
            hub_opts,
        )
        .unwrap(),
        tun: hub_tun,
    };
    let hub_port = hub.engine.status().local_port.unwrap();
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hub_port);

    let spoke_text = Zeroizing::new(spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let spoke = Side {
        engine: Engine::start_with_options(
            &config::parse(&spoke_text).unwrap(),
            Some(endpoint),
            OwnedFd::from(spoke_end),
            Framing::Utun,
            NetChange::SwapSocket,
            spoke_opts,
        )
        .unwrap(),
        tun: spoke_tun,
    };
    let pair = Pair { spoke, hub };

    let status = pair
        .spoke
        .wait_for("PQC QUIC handshake", |s| s.handshake_age_s.is_some());
    assert_eq!(status.state, State::Running);
    assert_eq!(status.backend, SpokeBackend::Quinn);
    assert_eq!(status.cert_mode, Some(CertMode::SelfIssued));
    assert_eq!(status.pq_kem, Some(PqKem::MlKem1024));
    assert_eq!(status.pq_sig, Some(PqSig::MlDsa87));

    exchange(&pair, b"pqc-self-issued");
    let counted = pair.spoke.engine.status();
    assert!(
        counted.rx_bytes > 0 && counted.tx_bytes > 0,
        "{}",
        counted.to_json()
    );
    assert!(counted.to_json().contains("\"backend\":\"quinn\""));

    // Network change hitlessly rebinds the UDP socket (after SWAP_HOLD) and the hub roams.
    let first_port = counted.local_port.unwrap();
    pair.spoke.engine.net_changed().unwrap();
    let swapped = pair.spoke.wait_for("new QUIC UDP socket", |s| {
        s.local_port.is_some_and(|p| p != first_port)
    });
    let new_port = swapped.local_port.unwrap();
    pair.hub.wait_for("hub roams to new QUIC socket", |s| {
        s.endpoint.is_some_and(|e| e.port() == new_port)
    });
    exchange(&pair, b"pqc-after-swap");

    // Switching endpoint to IPv6 loopback roams seamlessly.
    let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, hub_port));
    pair.spoke.engine.set_endpoint(v6).unwrap();
    pair.spoke
        .wait_for("IPv6 QUIC endpoint", |s| s.endpoint == Some(v6));
    pair.hub
        .wait_for("hub roams to IPv6", |s| s.endpoint.is_some_and(|e| e.is_ipv6()));
    exchange(&pair, b"pqc-over-ipv6");

    // Sleep closes UDP socket; wake establishes a fresh PQC mTLS session.
    let start = Instant::now();
    pair.spoke.engine.sleep().unwrap();
    assert!(start.elapsed() < Duration::from_secs(2));
    let asleep = pair.spoke.engine.status();
    assert_eq!(asleep.state, State::Suspended);
    assert_eq!(asleep.local_port, None);
    pair.spoke.engine.wake().unwrap();
    pair.spoke.wait_for("QUIC awake", |s| {
        s.state == State::Running && s.handshake_age_s.is_some()
    });
    exchange(&pair, b"pqc-after-wake");

    stop_within_2s(&pair.spoke);
    stop_within_2s(&pair.hub);
}

#[cfg(feature = "backend-quinn")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end OwnerCa + rogue CA rejection scenario, read top to bottom"
)]
fn quinn_owner_ca_cnsa2_roundtrip_and_rogue_ca_rejection() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use hopak_proto::WgPublicKey;
    use hopak_quinn::{
        CERT_ROTATION_SECS, CaSecretSeed, OwnerCaSigner, QuicIdentitySeed, derive_participant_spki_from_seed,
    };
    use hopak_trust::WgSecretKey;
    use hpk_spoke::options::{CertMode, PqKem, PqSig};
    use hpk_spoke::{SpokeBackend, TunnelOptions};

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .saturating_sub(60);
    let (spoke_text, hub_text, _) = configs(false, "PersistentKeepalive = 25\n");
    let hub_cfg = config::parse(&hub_text).unwrap();
    let spoke_cfg_template = config::parse(&spoke_text.replace("ENDPOINT", "127.0.0.1:51822")).unwrap();

    let ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x42; 32]), PqSig::MlDsa87);
    let ca_cert = ca.root_ca_cert_der().unwrap();
    let hub_sk = WgSecretKey::from_bytes(hub_cfg.private_key().unwrap().expose());
    let spoke_sk = WgSecretKey::from_bytes(spoke_cfg_template.private_key().unwrap().expose());
    let hub_seed = Zeroizing::new([0x41_u8; 32]);
    let spoke_seed = Zeroizing::new([0x42_u8; 32]);
    let hub_spki = derive_participant_spki_from_seed(
        &QuicIdentitySeed::from_bytes(&hub_seed),
        WgPublicKey::from_bytes(*hub_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let spoke_spki = derive_participant_spki_from_seed(
        &QuicIdentitySeed::from_bytes(&spoke_seed),
        WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let hub_leaf = ca
        .issue_participant_cert_at(
            WgPublicKey::from_bytes(*hub_sk.public_key().as_bytes()),
            &hub_spki,
            now_secs,
            CERT_ROTATION_SECS,
        )
        .unwrap();
    let spoke_leaf = ca
        .issue_participant_cert_at(
            WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
            &spoke_spki,
            now_secs,
            CERT_ROTATION_SECS,
        )
        .unwrap();

    let hub_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(ca_cert.as_ref().to_vec()),
        participant_cert_der: Some(hub_leaf.as_ref().to_vec()),
        quic_identity_seed: Some(hub_seed),
        ..TunnelOptions::default()
    };
    let spoke_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(ca_cert.as_ref().to_vec()),
        participant_cert_der: Some(spoke_leaf.as_ref().to_vec()),
        quic_identity_seed: Some(spoke_seed.clone()),
        ..TunnelOptions::default()
    };

    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hub = Side {
        engine: Engine::start_with_options(
            &hub_cfg,
            None,
            OwnedFd::from(hub_end),
            Framing::Plain,
            NetChange::SwapSocket,
            hub_opts,
        )
        .unwrap(),
        tun: hub_tun,
    };
    let hub_port = hub.engine.status().local_port.unwrap();
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hub_port);
    let spoke_text = Zeroizing::new(spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let spoke_cfg = config::parse(&spoke_text).unwrap();

    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let spoke = Side {
        engine: Engine::start_with_options(
            &spoke_cfg,
            Some(endpoint),
            OwnedFd::from(spoke_end),
            Framing::Utun,
            NetChange::SwapSocket,
            spoke_opts,
        )
        .unwrap(),
        tun: spoke_tun,
    };
    let pair = Pair { spoke, hub };
    let status = pair
        .spoke
        .wait_for("OwnerCa handshake", |s| s.handshake_age_s.is_some());
    assert_eq!(status.cert_mode, Some(CertMode::OwnerCa));
    pair.hub
        .wait_for("hub OwnerCa handshake", |s| s.handshake_age_s.is_some());
    exchange(&pair, b"pqc-owner-ca");
    stop_within_2s(&pair.spoke);

    // A rogue Owner CA is rejected and passes zero packets.
    let rogue_ca = OwnerCaSigner::new(CaSecretSeed::from_bytes(&[0x99; 32]), PqSig::MlDsa87);
    let rogue_cert = rogue_ca.root_ca_cert_der().unwrap();
    let rogue_leaf = rogue_ca
        .issue_participant_cert_at(
            WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
            &spoke_spki,
            now_secs,
            CERT_ROTATION_SECS,
        )
        .unwrap();
    let rogue_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(rogue_cert.as_ref().to_vec()),
        participant_cert_der: Some(rogue_leaf.as_ref().to_vec()),
        quic_identity_seed: Some(spoke_seed),
        ..TunnelOptions::default()
    };
    let (rogue_end, rogue_tun) = UnixDatagram::pair().unwrap();
    let rogue = Side {
        engine: Engine::start_with_options(
            &spoke_cfg,
            Some(endpoint),
            OwnedFd::from(rogue_end),
            Framing::Utun,
            NetChange::SwapSocket,
            rogue_opts,
        )
        .unwrap(),
        tun: rogue_tun,
    };
    rogue.send(&utun(&udp4(SPOKE4, HUB4, b"rogue")));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(rogue.engine.status().handshake_age_s, None);
    assert_nothing_out(&pair.hub, "rogue OwnerCa must not pass data");
    stop_within_2s(&rogue);
    stop_within_2s(&pair.hub);
}

#[cfg(feature = "backend-quinn")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end profile-comment SPKI pinning positive and fail-closed negative test"
)]
fn quinn_self_issued_profile_comments_pin_both_sides_and_reject_unpinned() {
    use hopak_proto::WgPublicKey;
    use hopak_quinn::{QuicIdentitySeed, QuicSpkiCommit, derive_participant_spki_from_seed};
    use hopak_trust::WgSecretKey;
    use hpk_spoke::options::{CertMode, PqKem, PqSig};

    let (base_spoke_text, hub_text, _) = configs(false, "PersistentKeepalive = 25\n");
    let hub_cfg = config::parse(&hub_text).unwrap();
    let spoke_cfg_template = config::parse(&base_spoke_text.replace("ENDPOINT", "127.0.0.1:51823")).unwrap();
    let hub_sk = WgSecretKey::from_bytes(hub_cfg.private_key().unwrap().expose());
    let spoke_sk = WgSecretKey::from_bytes(spoke_cfg_template.private_key().unwrap().expose());

    let hub_seed = Zeroizing::new([0x61_u8; 32]);
    let spoke_seed = Zeroizing::new([0x62_u8; 32]);
    let unrelated_app_seed = Zeroizing::new([0x63_u8; 32]);
    let hub_spki = derive_participant_spki_from_seed(
        &QuicIdentitySeed::from_bytes(&hub_seed),
        WgPublicKey::from_bytes(*hub_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let spoke_spki = derive_participant_spki_from_seed(
        &QuicIdentitySeed::from_bytes(&spoke_seed),
        WgPublicKey::from_bytes(*spoke_sk.public_key().as_bytes()),
        PqSig::MlDsa87,
    )
    .unwrap();
    let hub_commit = QuicSpkiCommit::compute(&hub_spki);
    let spoke_commit = QuicSpkiCommit::compute(&spoke_spki);

    let hub_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        quic_identity_seed: Some(hub_seed),
        peer_spki_commit: Some(*spoke_commit.as_bytes()),
        ..TunnelOptions::default()
    };
    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hub = Side {
        engine: Engine::start_with_options(
            &hub_cfg,
            None,
            OwnedFd::from(hub_end),
            Framing::Plain,
            NetChange::SwapSocket,
            hub_opts,
        )
        .unwrap(),
        tun: hub_tun,
    };
    let hub_port = hub.engine.status().local_port.unwrap();
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hub_port);

    // 1. Spoke profile with `# Hopak-QuicSeed` and `# Hopak-GatewaySpki` (and NO `PresharedKey`)
    //    must override any unrelated app-local seed and automatically pin the hub even when
    //    `TunnelOptions.peer_spki_commit` is `None`.
    let spoke_without_psk: String = base_spoke_text
        .lines()
        .filter(|line| !line.starts_with("PresharedKey ="))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let spoke_with_comments = Zeroizing::new(
        spoke_without_psk
            .replace("ENDPOINT", &endpoint.to_string())
            .replace(
                "[Interface]\n",
                &format!(
                    "[Interface]\n# Hopak-QuicSeed = {}\n",
                    STANDARD.encode(spoke_seed.as_slice())
                ),
            )
            .replace(
                "[Peer]\n",
                &format!(
                    "[Peer]\n# Hopak-GatewaySpki = {}\n",
                    STANDARD.encode(hub_commit.as_bytes())
                ),
            ),
    );
    let spoke_cfg = config::parse(&spoke_with_comments).unwrap();
    assert!(spoke_cfg.preshared_key().is_none());
    assert!(spoke_cfg.quic_seed().is_some());
    assert_eq!(spoke_cfg.gateway_spki(), Some(hub_commit.as_bytes()));

    let app_default_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        quic_identity_seed: Some(unrelated_app_seed),
        peer_spki_commit: None,
        ..TunnelOptions::default()
    };
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let spoke = Side {
        engine: Engine::start_with_options(
            &spoke_cfg,
            Some(endpoint),
            OwnedFd::from(spoke_end),
            Framing::Utun,
            NetChange::SwapSocket,
            app_default_opts,
        )
        .unwrap(),
        tun: spoke_tun,
    };
    let pair = Pair { spoke, hub };
    let status = pair.spoke.wait_for("profile-comment SPKI PQC handshake", |s| {
        s.handshake_age_s.is_some()
    });
    assert_eq!(status.state, State::Running);
    assert_eq!(status.backend, SpokeBackend::Quinn);
    pair.hub
        .wait_for("hub sees profile-comment spoke handshake", |s| {
            s.handshake_age_s.is_some()
        });
    exchange(&pair, b"pqc-profile-comments");
    stop_within_2s(&pair.spoke);

    // 2. Fail-closed check: omitting `# Hopak-GatewaySpki` (with `peer_spki_commit: None`) must NOT
    //    complete a SelfIssued handshake or pass traffic.
    let unpinned_text = Zeroizing::new(base_spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let unpinned_cfg = config::parse(&unpinned_text).unwrap();
    let (unpinned_end, unpinned_tun) = UnixDatagram::pair().unwrap();
    let unpinned = Side {
        engine: Engine::start_with_options(
            &unpinned_cfg,
            Some(endpoint),
            OwnedFd::from(unpinned_end),
            Framing::Utun,
            NetChange::SwapSocket,
            TunnelOptions {
                backend: SpokeBackend::Quinn,
                cert_mode: CertMode::SelfIssued,
                pq_kem: PqKem::MlKem1024,
                pq_sig: PqSig::MlDsa87,
                quic_identity_seed: Some(spoke_seed),
                peer_spki_commit: None,
                ..TunnelOptions::default()
            },
        )
        .unwrap(),
        tun: unpinned_tun,
    };
    unpinned.send(&utun(&udp4(SPOKE4, HUB4, b"unpinned")));
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(unpinned.engine.status().handshake_age_s, None);
    assert_nothing_out(&pair.hub, "unpinned SelfIssued spoke must fail closed");
    stop_within_2s(&unpinned);
    stop_within_2s(&pair.hub);
}

#[cfg(feature = "backend-quinn")]
struct ThreeTierSpvFixture {
    mesh: hopak_proto::MeshId,
    root: hopak_pki::RootCa,
    issuing: hopak_pki::IssuingCa,
    now_secs: u64,
}

#[cfg(feature = "backend-quinn")]
impl ThreeTierSpvFixture {
    fn new(mesh_byte: u8) -> Self {
        use std::time::{SystemTime, UNIX_EPOCH};

        use hopak_pki::{
            DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS, DEFAULT_ROOT_CA_LIFETIME_SECS, NameConstraintsSpec,
            PkiKeyPair, PkiSigAlg, RootCa,
        };
        use hopak_proto::MeshId;

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(60);
        let mesh = MeshId::from_bytes([mesh_byte; 32]);
        let root = RootCa::new_root(
            PkiKeyPair::generate(PkiSigAlg::MlDsa87).unwrap(),
            "Hopak Spoke Test Root G1",
            now_secs.saturating_sub(3600),
            DEFAULT_ROOT_CA_LIFETIME_SECS,
        )
        .unwrap();
        let issuing = root
            .issue_issuing_ca(
                PkiKeyPair::generate(PkiSigAlg::MlDsa87).unwrap(),
                "Hopak Spoke Test Issuing CA",
                Some(&NameConstraintsSpec::for_mesh(mesh, Vec::new())),
                now_secs.saturating_sub(600),
                DEFAULT_INTERMEDIATE_CA_LIFETIME_SECS,
            )
            .unwrap();
        Self {
            mesh,
            root,
            issuing,
            now_secs,
        }
    }

    fn issue_chain(
        &self,
        common_name: &str,
        wg_key: hopak_proto::WgPublicKey,
        seed: &[u8; 32],
        roles: &[hopak_proto::CertRole],
        posture: hopak_proto::SecurityPosture,
    ) -> Vec<Vec<u8>> {
        use hopak_pki::{CERT_ROTATION_SECS, LeafClaims, LeafUsage, SubjectAltName, peer_mesh_dns_name};
        use hopak_quinn::{PqSig, QuicIdentitySeed, derive_participant_spki_from_seed};

        let spki =
            derive_participant_spki_from_seed(&QuicIdentitySeed::from_bytes(seed), wg_key, PqSig::MlDsa87)
                .unwrap();
        let mut claims = LeafClaims::new()
            .with_mesh_id(self.mesh)
            .with_peer_key(wg_key)
            .with_posture(posture);
        for &role in roles {
            claims = claims.with_role(role);
        }
        let leaf_der = self
            .issuing
            .issue_operational_leaf(
                &spki,
                common_name,
                &[SubjectAltName::Dns(peer_mesh_dns_name(wg_key, self.mesh))],
                &claims,
                LeafUsage::MutualPeerAuth,
                self.now_secs,
                CERT_ROTATION_SECS,
            )
            .unwrap();
        vec![leaf_der, self.issuing.cert_der().to_vec()]
    }
}

#[cfg(feature = "backend-quinn")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end 3-tier RootCa -> IssuingCa -> Leaf SPV status inspection scenario"
)]
fn quinn_three_tier_spv_surfaces_verified_gateway_posture_in_status_json() {
    use hopak_proto::{
        AttestationLevel, CertRole, HardwareRot, OsFamily, OsPosture, OsVersion, PosturePolicy,
        SecurityPosture, WgPublicKey,
    };
    use hopak_trust::WgSecretKey;
    use hpk_spoke::options::{CertMode, PqKem, PqSig};

    let idle: serde_json::Value = serde_json::from_str(&Status::idle_json(State::Stopped)).unwrap();
    assert_eq!(idle["spv_require_hardware_rot"], false);
    assert!(idle["peer_rot"].is_null());
    assert!(idle["peer_os"].is_null());
    assert!(idle["peer_attestation"].is_null());
    assert!(idle["peer_epoch"].is_null());
    assert_eq!(idle["peer_roles"], serde_json::json!([]));
    assert!(idle["last_posture_rejection"].is_null());

    let fx = ThreeTierSpvFixture::new(0xA1);
    let (spoke_text, hub_text, _) = configs(false, "PersistentKeepalive = 25\n");
    let hub_cfg = config::parse(&hub_text).unwrap();
    let spoke_cfg_tmp = config::parse(&spoke_text.replace("ENDPOINT", "127.0.0.1:51822")).unwrap();
    let hub_pk = WgPublicKey::from_bytes(
        *WgSecretKey::from_bytes(hub_cfg.private_key().unwrap().expose())
            .public_key()
            .as_bytes(),
    );
    let spoke_pk = WgPublicKey::from_bytes(
        *WgSecretKey::from_bytes(spoke_cfg_tmp.private_key().unwrap().expose())
            .public_key()
            .as_bytes(),
    );

    let hub_seed = Zeroizing::new([0x81_u8; 32]);
    let spoke_seed = Zeroizing::new([0x82_u8; 32]);
    let hub_posture = SecurityPosture::new(
        OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)),
        HardwareRot::Tpm2,
        AttestationLevel::MeasuredBoot,
        3,
    )
    .with_attestation_digest([0xA1; 32]);
    let spoke_posture = SecurityPosture::new(
        OsPosture::new(OsFamily::Ios, OsVersion::new(18, 4, 0)),
        HardwareRot::SecureEnclave,
        AttestationLevel::HardwareAttested,
        1,
    )
    .with_attestation_digest([0xA2; 32]);
    let hub_chain = fx.issue_chain(
        "gw-tpm-hub",
        hub_pk,
        &hub_seed,
        &[CertRole::Hub, CertRole::Gateway],
        hub_posture,
    );
    let spoke_chain = fx.issue_chain(
        "ios-se-spoke",
        spoke_pk,
        &spoke_seed,
        &[CertRole::Spoke],
        spoke_posture,
    );

    let hub_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(fx.root.cert_der().to_vec()),
        participant_chain_der: hub_chain,
        mesh_id: Some(fx.mesh),
        quic_identity_seed: Some(hub_seed),
        posture_policy: PosturePolicy::require_hardware_rot(),
        ..TunnelOptions::default()
    };
    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hub = Side {
        engine: Engine::start_with_options(
            &hub_cfg,
            None,
            OwnedFd::from(hub_end),
            Framing::Plain,
            NetChange::SwapSocket,
            hub_opts,
        )
        .unwrap(),
        tun: hub_tun,
    };
    let hub_port = hub.engine.status().local_port.unwrap();
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hub_port);

    let spoke_text = Zeroizing::new(spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let spoke_cfg = config::parse(&spoke_text).unwrap();
    let spoke_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(fx.root.cert_der().to_vec()),
        participant_chain_der: spoke_chain,
        // Omitted on purpose: the engine derives the mesh scope from the leaf's `urn:hopak:mesh:` claim.
        mesh_id: None,
        quic_identity_seed: Some(spoke_seed),
        posture_policy: PosturePolicy::require_hardware_rot(),
        ..TunnelOptions::default()
    };
    assert_eq!(spoke_opts.effective_mesh_id(), Some(fx.mesh));
    assert_eq!(spoke_opts.to_quinn_settings().mesh_id, Some(fx.mesh));
    let explicit_other = TunnelOptions {
        mesh_id: Some(hopak_proto::MeshId::from_bytes([0x11; 32])),
        ..spoke_opts.clone()
    };
    assert_eq!(
        explicit_other.effective_mesh_id(),
        Some(hopak_proto::MeshId::from_bytes([0x11; 32])),
        "an explicit mesh_id_hex wins over the leaf claim"
    );
    let (spoke_end, spoke_tun) = UnixDatagram::pair().unwrap();
    spoke_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let spoke = Side {
        engine: Engine::start_with_options(
            &spoke_cfg,
            Some(endpoint),
            OwnedFd::from(spoke_end),
            Framing::Utun,
            NetChange::SwapSocket,
            spoke_opts,
        )
        .unwrap(),
        tun: spoke_tun,
    };
    let pair = Pair { spoke, hub };

    let status = pair.spoke.wait_for("3-tier SPV handshake", |s| {
        s.handshake_age_s.is_some() && s.peer_rot.is_some()
    });
    assert_eq!(status.cert_mode, Some(CertMode::OwnerCa));
    assert!(status.spv_require_hardware_rot);
    assert_eq!(status.peer_rot, Some(HardwareRot::Tpm2));
    assert_eq!(
        status.peer_os,
        Some(OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 4)))
    );
    assert_eq!(status.peer_attestation, Some(AttestationLevel::MeasuredBoot));
    assert_eq!(status.peer_epoch, Some(3));
    assert_eq!(status.peer_roles, vec![CertRole::Hub, CertRole::Gateway]);
    assert_eq!(status.last_posture_rejection, None);

    let spoke_json: serde_json::Value = serde_json::from_str(&status.to_json()).unwrap();
    assert_eq!(spoke_json["spv_require_hardware_rot"], true, "{spoke_json}");
    assert_eq!(spoke_json["peer_rot"], "tpm2", "{spoke_json}");
    assert_eq!(spoke_json["peer_os"], "linux:6.12.4", "{spoke_json}");
    assert!(spoke_json["last_posture_rejection"].is_null(), "{spoke_json}");
    assert_eq!(spoke_json["peer_attestation"], "measured-boot", "{spoke_json}");
    assert_eq!(spoke_json["peer_epoch"], 3, "{spoke_json}");
    assert_eq!(
        spoke_json["peer_roles"],
        serde_json::json!(["hub", "gateway"]),
        "{spoke_json}"
    );

    exchange(&pair, b"pqc-3tier-spv");

    let hub_status = pair
        .hub
        .wait_for("hub sees spoke posture", |s| s.peer_rot.is_some());
    let hub_json: serde_json::Value = serde_json::from_str(&hub_status.to_json()).unwrap();
    assert_eq!(hub_json["peer_rot"], "secure-enclave", "{hub_json}");
    assert_eq!(hub_json["peer_os"], "ios:18.4.0", "{hub_json}");
    assert_eq!(hub_json["peer_attestation"], "hardware-attested", "{hub_json}");
    assert_eq!(hub_json["peer_epoch"], 1, "{hub_json}");
    assert_eq!(hub_json["peer_roles"], serde_json::json!(["spoke"]), "{hub_json}");

    stop_within_2s(&pair.spoke);
    stop_within_2s(&pair.hub);
}

#[cfg(feature = "backend-quinn")]
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end strict vs permissive SPV hardware-RoT enforcement against a software gateway"
)]
fn quinn_spv_require_hardware_rot_rejects_software_gateway_while_permissive_connects() {
    use hopak_proto::{
        AttestationLevel, CertRole, HardwareRot, OsFamily, OsPosture, OsVersion, PosturePolicy,
        SecurityPosture, WgPublicKey,
    };
    use hopak_trust::WgSecretKey;
    use hpk_spoke::options::{CertMode, PqKem, PqSig};

    let fx = ThreeTierSpvFixture::new(0xB2);
    let (spoke_text, hub_text, _) = configs(false, "PersistentKeepalive = 25\n");
    let hub_cfg = config::parse(&hub_text).unwrap();
    let spoke_cfg_tmp = config::parse(&spoke_text.replace("ENDPOINT", "127.0.0.1:51822")).unwrap();
    let hub_pk = WgPublicKey::from_bytes(
        *WgSecretKey::from_bytes(hub_cfg.private_key().unwrap().expose())
            .public_key()
            .as_bytes(),
    );
    let spoke_pk = WgPublicKey::from_bytes(
        *WgSecretKey::from_bytes(spoke_cfg_tmp.private_key().unwrap().expose())
            .public_key()
            .as_bytes(),
    );

    let hub_seed = Zeroizing::new([0x91_u8; 32]);
    let spoke_seed = Zeroizing::new([0x92_u8; 32]);
    let sw_hub_posture = SecurityPosture::new(
        OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 0)),
        HardwareRot::Software,
        AttestationLevel::SelfReported,
        1,
    );
    let spoke_posture = SecurityPosture::new(
        OsPosture::new(OsFamily::Ios, OsVersion::new(18, 4, 0)),
        HardwareRot::SecureEnclave,
        AttestationLevel::HardwareAttested,
        1,
    )
    .with_attestation_digest([0xB2; 32]);
    let sw_hub_chain = fx.issue_chain(
        "gw-software-hub",
        hub_pk,
        &hub_seed,
        &[CertRole::Gateway],
        sw_hub_posture,
    );
    let spoke_chain = fx.issue_chain(
        "ios-se-spoke",
        spoke_pk,
        &spoke_seed,
        &[CertRole::Spoke],
        spoke_posture,
    );

    // Software-only gateway running a valid 3-tier chain.
    let hub_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(fx.root.cert_der().to_vec()),
        participant_chain_der: sw_hub_chain,
        mesh_id: Some(fx.mesh),
        quic_identity_seed: Some(hub_seed),
        posture_policy: PosturePolicy::permissive(),
        ..TunnelOptions::default()
    };
    let (hub_end, hub_tun) = UnixDatagram::pair().unwrap();
    hub_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let hub = Side {
        engine: Engine::start_with_options(
            &hub_cfg,
            None,
            OwnedFd::from(hub_end),
            Framing::Plain,
            NetChange::SwapSocket,
            hub_opts,
        )
        .unwrap(),
        tun: hub_tun,
    };
    let hub_port = hub.engine.status().local_port.unwrap();
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hub_port);
    let spoke_text = Zeroizing::new(spoke_text.replace("ENDPOINT", &endpoint.to_string()));
    let spoke_cfg = config::parse(&spoke_text).unwrap();

    // 1. Strict spoke (`spv_require_hardware_rot: true`) rejects the software-only gateway.
    let strict_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(fx.root.cert_der().to_vec()),
        participant_chain_der: spoke_chain.clone(),
        mesh_id: Some(fx.mesh),
        quic_identity_seed: Some(spoke_seed.clone()),
        posture_policy: PosturePolicy::require_hardware_rot(),
        ..TunnelOptions::default()
    };
    let (strict_end, strict_tun) = UnixDatagram::pair().unwrap();
    let strict_spoke = Side {
        engine: Engine::start_with_options(
            &spoke_cfg,
            Some(endpoint),
            OwnedFd::from(strict_end),
            Framing::Utun,
            NetChange::SwapSocket,
            strict_opts,
        )
        .unwrap(),
        tun: strict_tun,
    };
    strict_spoke.send(&utun(&udp4(SPOKE4, HUB4, b"blocked-sw-gw")));
    std::thread::sleep(Duration::from_millis(600));
    let strict_status = strict_spoke.engine.status();
    assert!(strict_status.spv_require_hardware_rot);
    assert_eq!(strict_status.handshake_age_s, None);
    assert_eq!(strict_status.peer_rot, None);
    // The refusal is explained in the status instead of a generic timeout.
    let refused = strict_spoke.wait_for("SPV rejection is reported", |s| {
        s.last_posture_rejection.is_some()
    });
    let rejection = refused.last_posture_rejection.clone().unwrap();
    assert_eq!(rejection.peer_rot, Some(HardwareRot::Software));
    assert_eq!(
        rejection.peer_os,
        Some(OsPosture::new(OsFamily::Linux, OsVersion::new(6, 12, 0)))
    );
    assert!(
        rejection.violation.contains("hardware Root of Trust"),
        "{rejection:?}"
    );
    assert!(rejection.at_unix > 0, "{rejection:?}");
    let refused_json: serde_json::Value = serde_json::from_str(&refused.to_json()).unwrap();
    assert_eq!(
        refused_json["last_posture_rejection"]["peer_rot"], "software",
        "{refused_json}"
    );
    assert_eq!(
        refused_json["last_posture_rejection"]["peer_os"], "linux:6.12.0",
        "{refused_json}"
    );
    assert!(
        refused_json["last_posture_rejection"]["violation"]
            .as_str()
            .is_some_and(|v| v.contains("hardware Root of Trust")),
        "{refused_json}"
    );
    assert_nothing_out(&hub, "strict spoke must reject software-only gateway");
    stop_within_2s(&strict_spoke);

    // 2. Permissive spoke connects cleanly to the exact same software-only gateway and surfaces its posture.
    let permissive_opts = TunnelOptions {
        backend: SpokeBackend::Quinn,
        cert_mode: CertMode::OwnerCa,
        pq_kem: PqKem::MlKem1024,
        pq_sig: PqSig::MlDsa87,
        owner_ca_cert_der: Some(fx.root.cert_der().to_vec()),
        participant_chain_der: spoke_chain,
        mesh_id: Some(fx.mesh),
        quic_identity_seed: Some(spoke_seed),
        posture_policy: PosturePolicy::permissive(),
        ..TunnelOptions::default()
    };
    let (perm_end, perm_tun) = UnixDatagram::pair().unwrap();
    perm_tun.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let permissive_spoke = Side {
        engine: Engine::start_with_options(
            &spoke_cfg,
            Some(endpoint),
            OwnedFd::from(perm_end),
            Framing::Utun,
            NetChange::SwapSocket,
            permissive_opts,
        )
        .unwrap(),
        tun: perm_tun,
    };
    let pair = Pair {
        spoke: permissive_spoke,
        hub,
    };
    let perm_status = pair
        .spoke
        .wait_for("permissive spoke connects to software gateway", |s| {
            s.handshake_age_s.is_some() && s.peer_rot.is_some()
        });
    assert!(!perm_status.spv_require_hardware_rot);
    assert_eq!(perm_status.last_posture_rejection, None);
    let perm_json: serde_json::Value = serde_json::from_str(&perm_status.to_json()).unwrap();
    assert_eq!(perm_json["spv_require_hardware_rot"], false, "{perm_json}");
    assert_eq!(perm_json["peer_rot"], "software", "{perm_json}");
    assert_eq!(perm_json["peer_os"], "linux:6.12.0", "{perm_json}");
    assert_eq!(perm_json["peer_attestation"], "self-reported", "{perm_json}");
    assert_eq!(
        perm_json["peer_roles"],
        serde_json::json!(["gateway"]),
        "{perm_json}"
    );

    exchange(&pair, b"permissive-accepts-sw-gw");
    stop_within_2s(&pair.spoke);
    stop_within_2s(&pair.hub);
}
