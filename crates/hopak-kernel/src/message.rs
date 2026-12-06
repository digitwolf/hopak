//! The WireGuard generic netlink messages the backend sends, built as values so that they are tested without
//! a kernel (the attribute layout of `include/uapi/linux/wireguard.h`).
//!
//! Every message names the device by its interface name and changes at most one peer. Messages that only set
//! one thing of a peer carry `WGPEER_F_UPDATE_ONLY`, so that they never create one (DESIGN.md section 5.2).
//! A message that holds a key is wiped with [`wipe`] once it has been written to the send buffer.

use std::net::{IpAddr, SocketAddr};

use hopak_core::IpNet;
use hopak_proto::WgPublicKey;
use hopak_trust::{Psk, WgSecretKey};
use netlink_packet_wireguard::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAllowedIpFlags,
    WireguardAttribute, WireguardCmd, WireguardMessage, WireguardPeer, WireguardPeerAttribute,
    WireguardPeerFlags,
};

use crate::device::PrefixChange;

/// How a peer loses an allowed address it should no longer have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Removal {
    /// `WGALLOWEDIP_F_REMOVE_ME` on each address to remove (Linux 6.16 and later). The other addresses are
    /// not touched, so the peer is never without them.
    RemoveMe,
    /// `WGPEER_F_REPLACE_ALLOWEDIPS` with the whole list, for a kernel that refuses the flag. The kernel
    /// empties the peer's list and fills it again in one request, so for a moment it holds nothing.
    Replace,
}

/// The exact number of attributes in a `set_device` message: interface name, private key, and listen port.
/// Pre-allocated so the attribute buffer never reallocates while holding the private key.
const DEVICE_ATTRIBUTES: usize = 3;

/// The most attributes a peer of one message has: key, flags or endpoint, preshared key, keepalive and
/// allowed addresses. A peer's list is allocated with room for all of them, so it never grows: a growing
/// `Vec` copies its items to a new buffer and frees the old one unwiped, preshared key included.
const PEER_ATTRIBUTES: usize = 5;

/// A request to dump the device.
pub(crate) fn get_device(ifname: &str) -> WireguardMessage {
    WireguardMessage {
        cmd: WireguardCmd::GetDevice,
        attributes: vec![WireguardAttribute::IfName(ifname.into())],
    }
}

/// Sets the device's private key and listen port, leaving its peers as they are.
///
/// The attribute buffer is pre-sized and populated with a zero placeholder first so the 32-byte key is
/// copied straight into its heap slot rather than passed by value on the stack.
pub(crate) fn set_device(ifname: &str, private_key: &WgSecretKey, listen_port: u16) -> WireguardMessage {
    let mut attributes = Vec::with_capacity(DEVICE_ATTRIBUTES);
    attributes.push(WireguardAttribute::IfName(ifname.into()));
    attributes.push(WireguardAttribute::PrivateKey([0; 32]));
    if let Some(WireguardAttribute::PrivateKey(slot)) = attributes.last_mut() {
        slot.copy_from_slice(private_key.expose_bytes());
    }
    attributes.push(WireguardAttribute::ListenPort(listen_port));
    WireguardMessage {
        cmd: WireguardCmd::SetDevice,
        attributes,
    }
}

/// Creates a peer with everything an `Upsert` names, its endpoint included (DESIGN.md section 5.2,
/// "Creation").
pub(crate) fn create_peer(
    ifname: &str,
    key: WgPublicKey,
    psk: Option<&Psk>,
    allowed_ips: &[IpNet],
    keepalive_s: u16,
    endpoint: Option<SocketAddr>,
) -> WireguardMessage {
    let mut attributes = Vec::with_capacity(PEER_ATTRIBUTES);
    attributes.push(WireguardPeerAttribute::PublicKey(*key.as_bytes()));
    if let Some(psk) = psk {
        attributes.push(WireguardPeerAttribute::PresharedKey([0; 32]));
        if let Some(WireguardPeerAttribute::PresharedKey(slot)) = attributes.last_mut() {
            slot.copy_from_slice(psk.expose_bytes());
        }
    }
    if let Some(endpoint) = endpoint {
        attributes.push(WireguardPeerAttribute::Endpoint(endpoint));
    }
    attributes.push(WireguardPeerAttribute::PersistentKeepalive(keepalive_s));
    if !allowed_ips.is_empty() {
        attributes.push(WireguardPeerAttribute::AllowedIps(
            allowed_ips
                .iter()
                .map(|prefix| allowed_ip(*prefix, false))
                .collect(),
        ));
    }
    one_peer(ifname, attributes)
}

/// Brings an existing peer to an `Upsert`: its preshared key, its keepalive where it changed, and the
/// difference of its allowed addresses. The endpoint is never written (DESIGN.md section 5.2, "Restart").
///
/// With [`Removal::Replace`] and something to remove, the whole list `all` is sent with the replace flag
/// instead of the difference.
pub(crate) fn update_peer(
    ifname: &str,
    key: WgPublicKey,
    psk: Option<&Psk>,
    keepalive_s: Option<u16>,
    change: &PrefixChange,
    all: &[IpNet],
    removal: Removal,
) -> WireguardMessage {
    let replace = removal == Removal::Replace && !change.remove.is_empty();
    let mut flags = WireguardPeerFlags::UpdateOnly;
    if replace {
        flags |= WireguardPeerFlags::ReplaceAllowedIps;
    }
    let mut attributes = Vec::with_capacity(PEER_ATTRIBUTES);
    attributes.push(WireguardPeerAttribute::PublicKey(*key.as_bytes()));
    attributes.push(WireguardPeerAttribute::Flags(flags));
    // `None` clears the preshared key: the kernel takes 32 zero bytes as no key. Copy in-place into the
    // heap slot when present to avoid stack copies of key material.
    attributes.push(WireguardPeerAttribute::PresharedKey([0; 32]));
    if let Some(psk) = psk
        && let Some(WireguardPeerAttribute::PresharedKey(slot)) = attributes.last_mut()
    {
        slot.copy_from_slice(psk.expose_bytes());
    }
    if let Some(keepalive_s) = keepalive_s {
        attributes.push(WireguardPeerAttribute::PersistentKeepalive(keepalive_s));
    }
    let allowed: Vec<WireguardAllowedIp> = if replace {
        all.iter().map(|prefix| allowed_ip(*prefix, false)).collect()
    } else {
        // Additions first, then removals: the two sets are disjoint, and the peer holds a superset of what it
        // shares with the new list for the whole request.
        let add = change.add.iter().map(|prefix| allowed_ip(*prefix, false));
        let remove = change.remove.iter().map(|prefix| allowed_ip(*prefix, true));
        add.chain(remove).collect()
    };
    if replace || !allowed.is_empty() {
        attributes.push(WireguardPeerAttribute::AllowedIps(allowed));
    }
    one_peer(ifname, attributes)
}

/// Sets the keepalive of a peer, if the device holds it.
pub(crate) fn set_keepalive(ifname: &str, key: WgPublicKey, keepalive_s: u16) -> WireguardMessage {
    one_peer(
        ifname,
        vec![
            WireguardPeerAttribute::PublicKey(*key.as_bytes()),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::UpdateOnly),
            WireguardPeerAttribute::PersistentKeepalive(keepalive_s),
        ],
    )
}

/// Writes the endpoint of a peer, if the device holds it. The session is kept (guarantee C2).
pub(crate) fn set_endpoint(ifname: &str, key: WgPublicKey, endpoint: SocketAddr) -> WireguardMessage {
    one_peer(
        ifname,
        vec![
            WireguardPeerAttribute::PublicKey(*key.as_bytes()),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::UpdateOnly),
            WireguardPeerAttribute::Endpoint(endpoint),
        ],
    )
}

/// Removes a peer; the kernel ignores the removal of one it does not hold.
pub(crate) fn remove_peer(ifname: &str, key: WgPublicKey) -> WireguardMessage {
    one_peer(
        ifname,
        vec![
            WireguardPeerAttribute::PublicKey(*key.as_bytes()),
            WireguardPeerAttribute::Flags(WireguardPeerFlags::RemoveMe),
        ],
    )
}

/// Zeroes every key a message holds: the device's private key and the peers' preshared keys. Public keys
/// stay, so a wiped message still says which peer it was about.
pub(crate) fn wipe(message: &mut WireguardMessage) {
    for attribute in &mut message.attributes {
        // The attribute enums are foreign and `#[non_exhaustive]`, so the arms that hold no secret are one.
        match attribute {
            WireguardAttribute::PrivateKey(key) => zeroize::Zeroize::zeroize(key),
            WireguardAttribute::Peers(peers) => {
                for attribute in peers.iter_mut().flat_map(|peer| peer.0.iter_mut()) {
                    if let WireguardPeerAttribute::PresharedKey(key) = attribute {
                        zeroize::Zeroize::zeroize(key);
                    }
                }
            }
            _ => {}
        }
    }
}

/// A set-device message that changes one peer.
fn one_peer(ifname: &str, peer: Vec<WireguardPeerAttribute>) -> WireguardMessage {
    WireguardMessage {
        cmd: WireguardCmd::SetDevice,
        attributes: vec![
            WireguardAttribute::IfName(ifname.into()),
            WireguardAttribute::Peers(vec![WireguardPeer(peer)]),
        ],
    }
}

/// One allowed address, flagged for removal or not.
fn allowed_ip(prefix: IpNet, remove: bool) -> WireguardAllowedIp {
    let family = match prefix.addr() {
        IpAddr::V4(_) => WireguardAddressFamily::Ipv4,
        IpAddr::V6(_) => WireguardAddressFamily::Ipv6,
    };
    let mut attributes = vec![
        WireguardAllowedIpAttr::Family(family),
        WireguardAllowedIpAttr::IpAddr(prefix.addr()),
        WireguardAllowedIpAttr::Cidr(prefix.prefix_len()),
    ];
    if remove {
        attributes.push(WireguardAllowedIpAttr::Flags(WireguardAllowedIpFlags::RemoveMe));
    }
    WireguardAllowedIp(attributes)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use netlink_packet_core::Emitable;

    use super::*;

    const IF: &str = "hpk0";

    fn net(text: &str) -> IpNet {
        let (addr, len) = text.split_once('/').unwrap();
        IpNet::new(addr.parse().unwrap(), len.parse().unwrap()).unwrap()
    }

    fn key(byte: u8) -> WgPublicKey {
        WgPublicKey::from_bytes([byte; 32])
    }

    /// The attributes of the one peer of a set-device message.
    fn peer_of(message: &WireguardMessage) -> &[WireguardPeerAttribute] {
        assert_eq!(message.cmd, WireguardCmd::SetDevice);
        assert_eq!(message.attributes[0], WireguardAttribute::IfName(IF.into()));
        let [_, WireguardAttribute::Peers(peers)] = message.attributes.as_slice() else {
            panic!("one peer: {:?}", message.attributes.len());
        };
        let [peer] = peers.as_slice() else {
            panic!("exactly one peer");
        };
        &peer.0
    }

    fn flags_of(peer: &[WireguardPeerAttribute]) -> Option<WireguardPeerFlags> {
        peer.iter().find_map(|attribute| match attribute {
            WireguardPeerAttribute::Flags(flags) => Some(*flags),
            _ => None,
        })
    }

    /// Each allowed address of the peer, as `(prefix, flagged for removal)`.
    fn allowed_of(peer: &[WireguardPeerAttribute]) -> Option<Vec<(IpNet, bool)>> {
        peer.iter().find_map(|attribute| match attribute {
            WireguardPeerAttribute::AllowedIps(allowed) => Some(
                allowed
                    .iter()
                    .map(|entry| {
                        let addr = entry
                            .iter()
                            .find_map(|a| match a {
                                WireguardAllowedIpAttr::IpAddr(ip) => Some(*ip),
                                _ => None,
                            })
                            .unwrap();
                        let cidr = entry
                            .iter()
                            .find_map(|a| match a {
                                WireguardAllowedIpAttr::Cidr(c) => Some(*c),
                                _ => None,
                            })
                            .unwrap();
                        let remove_me = WireguardAllowedIpAttr::Flags(WireguardAllowedIpFlags::RemoveMe);
                        let remove = entry.contains(&remove_me);
                        (IpNet::new(addr, cidr).unwrap(), remove)
                    })
                    .collect(),
            ),
            _ => None,
        })
    }

    #[test]
    fn creation_carries_the_endpoint_keepalive_and_every_prefix_and_no_update_only_flag() {
        let endpoint = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51821));
        let prefixes = [net("100.80.7.1/32"), net("fd00:1::/64")];
        let message = create_peer(IF, key(1), None, &prefixes, 25, Some(endpoint));
        let peer = peer_of(&message);
        assert_eq!(peer[0], WireguardPeerAttribute::PublicKey([1; 32]));
        assert!(peer.contains(&WireguardPeerAttribute::Endpoint(endpoint)));
        assert!(peer.contains(&WireguardPeerAttribute::PersistentKeepalive(25)));
        assert_eq!(flags_of(peer), None);
        assert!(
            !peer
                .iter()
                .any(|a| matches!(a, WireguardPeerAttribute::PresharedKey(_)))
        );
        assert_eq!(
            allowed_of(peer).unwrap(),
            [(prefixes[0], false), (prefixes[1], false)]
        );
    }

    #[test]
    fn a_keepalive_only_update_carries_no_allowed_addresses() {
        let message = update_peer(
            IF,
            key(2),
            None,
            Some(0),
            &PrefixChange::default(),
            &[],
            Removal::RemoveMe,
        );
        let peer = peer_of(&message);
        assert_eq!(allowed_of(peer), None);
        assert!(peer.contains(&WireguardPeerAttribute::PersistentKeepalive(0)));
        assert_eq!(flags_of(peer), Some(WireguardPeerFlags::UpdateOnly));
        assert!(
            !peer
                .iter()
                .any(|a| matches!(a, WireguardPeerAttribute::Endpoint(_)))
        );
    }

    #[test]
    fn an_update_sends_the_difference_with_removals_flagged_and_no_replace_flag() {
        let change = PrefixChange {
            add: vec![net("fd00:2::/64")],
            remove: vec![net("100.80.7.2/32")],
        };
        let all = [net("100.80.7.1/32"), net("fd00:2::/64")];
        for removal in [Removal::RemoveMe, Removal::Replace] {
            let message = update_peer(IF, key(3), None, None, &change, &all, removal);
            let peer = peer_of(&message);
            match removal {
                Removal::RemoveMe => {
                    assert_eq!(flags_of(peer), Some(WireguardPeerFlags::UpdateOnly));
                    assert_eq!(
                        allowed_of(peer).unwrap(),
                        [(change.add[0], false), (change.remove[0], true)]
                    );
                }
                Removal::Replace => {
                    assert_eq!(
                        flags_of(peer),
                        Some(WireguardPeerFlags::UpdateOnly | WireguardPeerFlags::ReplaceAllowedIps)
                    );
                    assert_eq!(allowed_of(peer).unwrap(), [(all[0], false), (all[1], false)]);
                }
            }
            assert!(
                !peer.contains(&WireguardPeerAttribute::PersistentKeepalive(0)),
                "unchanged keepalive"
            );
        }
    }

    #[test]
    fn additions_alone_never_use_the_replace_flag() {
        let change = PrefixChange {
            add: vec![net("fd00:2::/64")],
            remove: vec![],
        };
        let message = update_peer(
            IF,
            key(3),
            None,
            None,
            &change,
            &[net("fd00:2::/64")],
            Removal::Replace,
        );
        let peer = peer_of(&message);
        assert_eq!(flags_of(peer), Some(WireguardPeerFlags::UpdateOnly));
        assert_eq!(allowed_of(peer).unwrap(), [(change.add[0], false)]);
    }

    #[test]
    fn a_replace_to_nothing_still_sends_an_empty_list() {
        let change = PrefixChange {
            add: vec![],
            remove: vec![net("100.80.7.2/32")],
        };
        let message = update_peer(IF, key(3), None, None, &change, &[], Removal::Replace);
        assert_eq!(allowed_of(peer_of(&message)).unwrap(), []);
    }

    #[test]
    fn an_update_without_a_psk_clears_it_and_one_with_a_psk_sets_it() {
        let cleared = update_peer(
            IF,
            key(4),
            None,
            None,
            &PrefixChange::default(),
            &[],
            Removal::RemoveMe,
        );
        assert!(peer_of(&cleared).contains(&WireguardPeerAttribute::PresharedKey([0; 32])));
        let psk = Psk::from_bytes(&[0x5A; 32]);
        let set = update_peer(
            IF,
            key(4),
            Some(&psk),
            None,
            &PrefixChange::default(),
            &[],
            Removal::RemoveMe,
        );
        assert!(peer_of(&set).contains(&WireguardPeerAttribute::PresharedKey([0x5A; 32])));
    }

    #[test]
    fn single_field_changes_never_create_a_peer() {
        let endpoint = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 9), 51821));
        for message in [set_keepalive(IF, key(5), 25), set_endpoint(IF, key(5), endpoint)] {
            assert_eq!(flags_of(peer_of(&message)), Some(WireguardPeerFlags::UpdateOnly));
        }
        assert_eq!(
            flags_of(peer_of(&remove_peer(IF, key(5)))),
            Some(WireguardPeerFlags::RemoveMe)
        );
    }

    #[test]
    fn wiping_zeroes_the_private_key_and_every_psk_and_keeps_public_keys() {
        let secret = WgSecretKey::from_bytes(&[0x7B; 32]);
        let mut device = set_device(IF, &secret, 51821);
        assert!(
            device
                .attributes
                .contains(&WireguardAttribute::PrivateKey([0x7B; 32]))
        );
        wipe(&mut device);
        assert!(
            device
                .attributes
                .contains(&WireguardAttribute::PrivateKey([0; 32]))
        );
        assert!(device.attributes.contains(&WireguardAttribute::ListenPort(51821)));

        let psk = Psk::from_bytes(&[0x5A; 32]);
        let mut peer = create_peer(IF, key(6), Some(&psk), &[], 0, None);
        wipe(&mut peer);
        let attributes = peer_of(&peer);
        assert!(attributes.contains(&WireguardPeerAttribute::PresharedKey([0; 32])));
        assert!(attributes.contains(&WireguardPeerAttribute::PublicKey([6; 32])));
    }

    #[test]
    fn a_peer_with_a_psk_and_every_other_part_is_built_without_moving_its_attributes() {
        let psk = Psk::from_bytes(&[0x5A; 32]);
        let endpoint = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 51821));
        let prefixes = [net("100.80.7.1/32")];
        let created = create_peer(IF, key(7), Some(&psk), &prefixes, 25, Some(endpoint));
        let change = PrefixChange {
            add: prefixes.to_vec(),
            remove: vec![],
        };
        let updated = update_peer(
            IF,
            key(7),
            Some(&psk),
            Some(25),
            &change,
            &prefixes,
            Removal::RemoveMe,
        );
        for message in [created, updated] {
            let [_, WireguardAttribute::Peers(peers)] = message.attributes.as_slice() else {
                panic!("one peer");
            };
            let peer = &peers[0].0;
            assert_eq!(peer.len(), PEER_ATTRIBUTES);
            // Room for every attribute from the start: the list never grew, so no freed buffer held the key.
            assert_eq!(peer.capacity(), PEER_ATTRIBUTES);
        }
    }

    #[test]
    fn a_set_device_message_is_built_without_moving_its_attributes() {
        let secret = WgSecretKey::from_bytes(&[0x7B; 32]);
        let message = set_device(IF, &secret, 51821);
        assert_eq!(message.attributes.len(), DEVICE_ATTRIBUTES);
        // Room for every attribute from the start: the list never grew, so no freed buffer held the key.
        assert_eq!(message.attributes.capacity(), DEVICE_ATTRIBUTES);
    }

    #[test]
    fn a_set_device_message_emits_the_layout_of_the_uapi_header() {
        // ifname "hpk0" (type 2), private key (type 3) and listen port (type 6), each a 4-byte attribute
        // header, then the value padded to 4 bytes.
        let secret = WgSecretKey::from_bytes(&[0x7B; 32]);
        let message = set_device(IF, &secret, 0xCA6D);
        let mut bytes = vec![0; message.buffer_len()];
        message.emit(&mut bytes);
        let mut expected = vec![9, 0, 2, 0, b'h', b'p', b'k', b'0', 0, 0, 0, 0];
        expected.extend([36, 0, 3, 0]);
        expected.extend([0x7B; 32]);
        expected.extend([6, 0, 6, 0, 0x6D, 0xCA, 0, 0]);
        assert_eq!(bytes, expected);
    }
}
