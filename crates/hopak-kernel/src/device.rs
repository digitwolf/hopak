//! What the kernel holds for a device, read from a dump, and the difference of allowed addresses that brings
//! a peer to what an `Upsert` names (DESIGN.md section 5.2, on allowed addresses).

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use hopak_core::IpNet;
use hopak_proto::WgPublicKey;
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute, WireguardMessage,
    WireguardPeerAttribute, WireguardTimeSpec,
};

/// One peer as the kernel reports it. Its preshared key is not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PeerState {
    /// Where the peer's traffic goes now, if anywhere.
    pub(crate) endpoint: Option<SocketAddr>,
    /// The persistent keepalive interval in seconds; 0 is off.
    pub(crate) keepalive_s: u16,
    /// The wall-clock stamp of the last completed handshake; zero if there was none.
    pub(crate) last_handshake: WireguardTimeSpec,
    /// Bytes received from the peer.
    pub(crate) rx_bytes: u64,
    /// Bytes sent to the peer.
    pub(crate) tx_bytes: u64,
    /// The allowed addresses.
    pub(crate) allowed_ips: BTreeSet<IpNet>,
}

/// The peers of one device, by key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct DeviceState {
    /// Every peer the device holds.
    pub(crate) peers: BTreeMap<WgPublicKey, PeerState>,
}

impl DeviceState {
    /// Reads the messages of one dump of the device.
    ///
    /// The kernel splits a large device over several messages, and one peer's allowed addresses over two:
    /// the continuation repeats the peer's key and carries the remaining addresses alone. Every appearance of
    /// a key is therefore merged into one entry.
    pub(crate) fn from_dump(messages: &[WireguardMessage]) -> Result<Self, &'static str> {
        let mut state = Self::default();
        let peers = messages
            .iter()
            .flat_map(|message| &message.attributes)
            .filter_map(|attribute| match attribute {
                WireguardAttribute::Peers(peers) => Some(peers),
                _ => None,
            })
            .flatten();
        for peer in peers {
            let key = peer
                .iter()
                .find_map(|attribute| match attribute {
                    WireguardPeerAttribute::PublicKey(key) => Some(WgPublicKey::from_bytes(*key)),
                    _ => None,
                })
                .ok_or("holds a peer without a public key")?;
            let entry = state.peers.entry(key).or_insert_with(|| PeerState {
                endpoint: None,
                keepalive_s: 0,
                last_handshake: WireguardTimeSpec::default(),
                rx_bytes: 0,
                tx_bytes: 0,
                allowed_ips: BTreeSet::new(),
            });
            for attribute in peer.iter() {
                // The attribute enum is foreign and `#[non_exhaustive]`. What is not read here is skipped:
                // the public key, read above, the preshared key, the protocol version and the flags.
                match attribute {
                    WireguardPeerAttribute::Endpoint(endpoint) => entry.endpoint = Some(*endpoint),
                    WireguardPeerAttribute::PersistentKeepalive(interval) => entry.keepalive_s = *interval,
                    WireguardPeerAttribute::LastHandshake(stamp) => entry.last_handshake = *stamp,
                    WireguardPeerAttribute::RxBytes(bytes) => entry.rx_bytes = *bytes,
                    WireguardPeerAttribute::TxBytes(bytes) => entry.tx_bytes = *bytes,
                    WireguardPeerAttribute::AllowedIps(allowed) => {
                        for prefix in allowed {
                            entry.allowed_ips.insert(prefix_of(prefix)?);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(state)
    }

    /// Records that `key` was given `prefixes`. The kernel moves a prefix that another peer holds to the
    /// peer that is given it, so the same prefix leaves every other peer (DESIGN.md section 5.2).
    pub(crate) fn give(&mut self, key: WgPublicKey, prefixes: &[IpNet]) {
        for (other, peer) in &mut self.peers {
            if *other != key {
                for prefix in prefixes {
                    peer.allowed_ips.remove(prefix);
                }
            }
        }
    }
}

/// One allowed address of a dump as a prefix.
fn prefix_of(allowed: &WireguardAllowedIp) -> Result<IpNet, &'static str> {
    let mut addr = None;
    let mut len = None;
    let mut family = None;
    for attribute in allowed.iter() {
        match attribute {
            WireguardAllowedIpAttr::IpAddr(ip) => addr = Some(*ip),
            WireguardAllowedIpAttr::Cidr(cidr) => len = Some(*cidr),
            WireguardAllowedIpAttr::Family(f) => family = Some(*f),
            _ => {}
        }
    }
    let (Some(addr), Some(len)) = (addr, len) else {
        return Err("holds an allowed address without an address or a length");
    };
    let expected = if addr.is_ipv4() {
        WireguardAddressFamily::Ipv4
    } else {
        WireguardAddressFamily::Ipv6
    };
    if family.is_some_and(|family| family != expected) {
        return Err("holds an allowed address whose family does not match its address");
    }
    IpNet::new(addr, len).map_err(|_err| "holds an allowed address that is no prefix")
}

/// The allowed addresses to add to a peer and to take from it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PrefixChange {
    /// Prefixes the peer lacks, in rising order.
    pub(crate) add: Vec<IpNet>,
    /// Prefixes the peer holds and should not, in rising order.
    pub(crate) remove: Vec<IpNet>,
}

impl PrefixChange {
    /// The change from what a peer holds to what it should hold.
    pub(crate) fn between(current: &BTreeSet<IpNet>, desired: &BTreeSet<IpNet>) -> Self {
        Self {
            add: desired.difference(current).copied().collect(),
            remove: current.difference(desired).copied().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use netlink_packet_wireguard::WireguardPeer;
    use proptest::prelude::*;

    use super::*;

    fn net(text: &str) -> IpNet {
        let (addr, len) = text.split_once('/').unwrap();
        IpNet::new(addr.parse().unwrap(), len.parse().unwrap()).unwrap()
    }

    fn set(texts: &[&str]) -> BTreeSet<IpNet> {
        texts.iter().map(|text| net(text)).collect()
    }

    fn allowed(prefix: IpNet) -> WireguardAllowedIp {
        let family = match prefix.addr() {
            IpAddr::V4(_) => WireguardAddressFamily::Ipv4,
            IpAddr::V6(_) => WireguardAddressFamily::Ipv6,
        };
        WireguardAllowedIp(vec![
            WireguardAllowedIpAttr::Family(family),
            WireguardAllowedIpAttr::IpAddr(prefix.addr()),
            WireguardAllowedIpAttr::Cidr(prefix.prefix_len()),
        ])
    }

    fn dump_message(peers: Vec<WireguardPeer>) -> WireguardMessage {
        WireguardMessage {
            cmd: netlink_packet_wireguard::WireguardCmd::GetDevice,
            attributes: vec![
                WireguardAttribute::IfName("hpk0".into()),
                WireguardAttribute::PrivateKey([0x11; 32]),
                WireguardAttribute::Peers(peers),
            ],
        }
    }

    #[test]
    fn a_keepalive_only_change_has_no_prefixes() {
        let held = set(&["100.80.7.1/32", "fd00:1::1/128"]);
        assert_eq!(
            PrefixChange::between(&held, &held.clone()),
            PrefixChange::default()
        );
    }

    #[test]
    fn the_difference_adds_what_is_missing_and_removes_what_is_extra_only() {
        let held = set(&["100.80.7.1/32", "100.80.7.2/32", "fd00:1::/64"]);
        let wanted = set(&["100.80.7.1/32", "fd00:1::/64", "fd00:2::/64"]);
        let change = PrefixChange::between(&held, &wanted);
        assert_eq!(change.add, [net("fd00:2::/64")]);
        assert_eq!(change.remove, [net("100.80.7.2/32")]);
    }

    #[test]
    fn a_dump_split_inside_a_peer_merges_into_one_entry() {
        let key = [0x22; 32];
        let first = WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey(key),
            WireguardPeerAttribute::PresharedKey([0x33; 32]),
            WireguardPeerAttribute::Endpoint(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 51821))),
            WireguardPeerAttribute::PersistentKeepalive(25),
            WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                seconds: 1_800_000_000,
                nano_seconds: 5,
            }),
            WireguardPeerAttribute::RxBytes(10),
            WireguardPeerAttribute::TxBytes(20),
            WireguardPeerAttribute::AllowedIps(vec![allowed(net("100.80.7.1/32"))]),
        ]);
        let rest = WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey(key),
            WireguardPeerAttribute::AllowedIps(vec![allowed(net("fd00:1::/64"))]),
        ]);
        let other = WireguardPeer(vec![WireguardPeerAttribute::PublicKey([0x44; 32])]);
        let state =
            DeviceState::from_dump(&[dump_message(vec![first]), dump_message(vec![rest, other])]).unwrap();
        assert_eq!(state.peers.len(), 2);
        let peer = &state.peers[&WgPublicKey::from_bytes(key)];
        assert_eq!(peer.allowed_ips, set(&["100.80.7.1/32", "fd00:1::/64"]));
        assert_eq!(
            peer.endpoint,
            Some(SocketAddr::from((Ipv4Addr::new(192, 0, 2, 7), 51821)))
        );
        assert_eq!((peer.keepalive_s, peer.rx_bytes, peer.tx_bytes), (25, 10, 20));
        assert_eq!(peer.last_handshake.seconds, 1_800_000_000);
    }

    #[test]
    fn a_dump_that_is_not_a_device_is_refused() {
        let keyless = WireguardPeer(vec![WireguardPeerAttribute::RxBytes(1)]);
        assert_eq!(
            DeviceState::from_dump(&[dump_message(vec![keyless])]),
            Err("holds a peer without a public key")
        );
        let host_bits = WireguardAllowedIp(vec![
            WireguardAllowedIpAttr::IpAddr(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            WireguardAllowedIpAttr::Cidr(64),
        ]);
        let peer = WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey([1; 32]),
            WireguardPeerAttribute::AllowedIps(vec![host_bits]),
        ]);
        assert_eq!(
            DeviceState::from_dump(&[dump_message(vec![peer])]),
            Err("holds an allowed address that is no prefix")
        );
        let mismatch = WireguardAllowedIp(vec![
            WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv6),
            WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::new(100, 80, 7, 1))),
            WireguardAllowedIpAttr::Cidr(32),
        ]);
        let peer = WireguardPeer(vec![
            WireguardPeerAttribute::PublicKey([1; 32]),
            WireguardPeerAttribute::AllowedIps(vec![mismatch]),
        ]);
        let _err = DeviceState::from_dump(&[dump_message(vec![peer])]).unwrap_err();
    }

    #[test]
    fn a_prefix_given_to_one_peer_leaves_the_others_and_only_that_prefix() {
        let a = WgPublicKey::from_bytes([1; 32]);
        let b = WgPublicKey::from_bytes([2; 32]);
        let mut state = DeviceState::default();
        for (key, held) in [
            (a, &["100.80.7.0/24", "100.80.7.5/32"]),
            (b, &["100.80.7.6/32", "fd00::/64"]),
        ] {
            state.peers.insert(
                key,
                PeerState {
                    endpoint: None,
                    keepalive_s: 0,
                    last_handshake: WireguardTimeSpec::default(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    allowed_ips: set(held),
                },
            );
        }
        state.give(b, &[net("100.80.7.5/32"), net("fd00::/64")]);
        assert_eq!(state.peers[&a].allowed_ips, set(&["100.80.7.0/24"]));
        assert_eq!(state.peers[&b].allowed_ips, set(&["100.80.7.6/32", "fd00::/64"]));
    }

    fn prefixes() -> impl Strategy<Value = BTreeSet<IpNet>> {
        proptest::collection::btree_set((0_u8..16, 24_u8..=32), 0..12).prop_map(|items| {
            items
                .into_iter()
                .map(|(host, len)| {
                    let addr = Ipv4Addr::new(100, 80, 7, host.wrapping_mul(16));
                    IpNet::new(IpAddr::V4(addr), len).unwrap_or(IpNet::host(IpAddr::V4(addr)))
                })
                .collect()
        })
    }

    proptest! {
        #[test]
        fn applying_the_difference_gives_what_was_wanted(held in prefixes(), wanted in prefixes()) {
            let change = PrefixChange::between(&held, &wanted);
            let mut after = held.clone();
            for prefix in &change.add {
                prop_assert!(!held.contains(prefix));
                after.insert(*prefix);
            }
            for prefix in &change.remove {
                prop_assert!(!wanted.contains(prefix));
                after.remove(prefix);
            }
            prop_assert_eq!(&after, &wanted);
            // A prefix that both hold is never touched: the peer is never without it.
            for prefix in held.intersection(&wanted) {
                prop_assert!(!change.add.contains(prefix) && !change.remove.contains(prefix));
            }
        }
    }
}
