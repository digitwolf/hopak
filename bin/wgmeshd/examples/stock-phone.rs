//! A stand-in for the stock WireGuard app, for the namespace tests (`tests/m1-netns.sh`, `tests/m2-netns.sh`
//! and `tests/exit-netns.sh`): it reads the configuration text `wgmesh admin device add` prints (DESIGN.md
//! section 9.1), the 11-line one or the 12-line one of a device with the internet exit, and configures a
//! plain kernel WireGuard device from it, as the app would configure its tunnel.
//!
//! ```text
//! stock-phone CONFIG-FILE LISTEN-PORT
//! ```
//!
//! It creates and configures `wgm0` in the network namespace it runs in, through the kernel backend, and
//! prints one line per address and route the caller must add with `ip`, which the app's tunnel would set:
//! `address <prefix>`, `route <prefix>` and `mtu <n>`, then one `dns <address>` line per resolver of the
//! `DNS` line, which the app would ask for names and the rigs leave alone. It is test code: the keys it reads
//! come from a configuration made for the test, and it runs only inside a private network namespace.
#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout,
    reason = "a test helper, run by a test script"
)]

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::str::FromStr;

use wgmesh_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend};
use wgmesh_kernel::KernelBackend;
use wgmesh_proto::WgPublicKey;
use wgmesh_trust::{Psk, WgSecretKey};

/// What the configuration says.
struct Config {
    private_key: WgSecretKey,
    addresses: Vec<IpNet>,
    dns: Vec<IpAddr>,
    mtu: u16,
    peer: WgPublicKey,
    psk: Option<Psk>,
    endpoint: SocketAddr,
    allowed: Vec<IpNet>,
    keepalive: u16,
}

/// The 32 bytes of a key written in base64. The parser of public keys reads any such key; the bytes of a
/// secret one are moved into its secret type at once.
fn key_bytes(text: &str) -> [u8; 32] {
    *WgPublicKey::from_str(text)
        .expect("a key of 44 base64 characters")
        .as_bytes()
}

fn prefix(text: &str) -> IpNet {
    let (addr, len) = text.trim().split_once('/').expect("a prefix is address/length");
    IpNet::new(
        addr.parse::<IpAddr>().expect("an address"),
        len.parse().expect("a length"),
    )
    .expect("a prefix")
}

fn parse(text: &str) -> Config {
    let mut section = "";
    let mut private_key = None;
    let mut addresses = Vec::new();
    let mut dns = Vec::new();
    let mut mtu = 1280;
    let mut peer = None;
    let mut psk = None;
    let mut endpoint = None;
    let mut allowed = Vec::new();
    let mut keepalive = 0;
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if line.starts_with('[') {
            section = line;
            continue;
        }
        let (key, value) = line.split_once('=').expect("a line is key = value");
        let (key, value) = (key.trim(), value.trim());
        match (section, key) {
            ("[Interface]", "PrivateKey") => private_key = Some(WgSecretKey::from_bytes(&key_bytes(value))),
            ("[Interface]", "Address") => addresses = value.split(',').map(prefix).collect(),
            ("[Interface]", "DNS") => {
                dns = value
                    .split(',')
                    .map(|address| address.trim().parse().expect("a resolver address"))
                    .collect();
            }
            ("[Interface]", "MTU") => mtu = value.parse().expect("an MTU"),
            ("[Peer]", "PublicKey") => peer = Some(WgPublicKey::from_str(value).expect("a public key")),
            ("[Peer]", "PresharedKey") => psk = Some(Psk::from_bytes(&key_bytes(value))),
            ("[Peer]", "Endpoint") => {
                endpoint = value.to_socket_addrs().expect("an endpoint").next();
            }
            ("[Peer]", "AllowedIPs") => allowed = value.split(',').map(prefix).collect(),
            ("[Peer]", "PersistentKeepalive") => keepalive = value.parse().expect("a keepalive"),
            other => panic!("unexpected line {other:?}"),
        }
    }
    Config {
        private_key: private_key.expect("a PrivateKey line"),
        addresses,
        dns,
        mtu,
        peer: peer.expect("a PublicKey line"),
        psk,
        endpoint: endpoint.expect("an Endpoint line"),
        allowed,
        keepalive,
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args.next().expect("usage: stock-phone CONFIG-FILE LISTEN-PORT");
    let port: u16 = args.next().expect("a listen port").parse().expect("a port");
    let config = parse(&std::fs::read_to_string(path).expect("the configuration file"));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut device = KernelBackend::open(DeviceId::Mesh).unwrap();
        let spec = DeviceSpec {
            device: DeviceId::Mesh,
            private_key: config.private_key,
            listen_port: port,
            mtu: config.mtu,
        };
        device.configure(&spec).await.unwrap();
        let op = PeerOp::Upsert {
            key: config.peer,
            psk: config.psk,
            allowed_ips: config.allowed.clone(),
            keepalive_s: config.keepalive,
            initial_endpoint: Some(config.endpoint),
        };
        device.apply(&[op]).await.unwrap();
    });
    for address in &config.addresses {
        println!("address {address}");
    }
    for route in &config.allowed {
        println!("route {route}");
    }
    println!("mtu {}", config.mtu);
    for resolver in &config.dns {
        println!("dns {resolver}");
    }
}
