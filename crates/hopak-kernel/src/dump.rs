//! Secret-free WireGuard `WG_CMD_GET_DEVICE` netlink dump parser (ISSUES #39).
//!
//! `netlink-packet-wireguard`'s own `WireguardMessage` parser pushes every attribute, including
//! `WGDEVICE_A_PRIVATE_KEY` and `WGPEER_A_PRESHARED_KEY`, into growing `Vec`s whose reallocated buffers
//! are freed without wiping, drops half-built keys unwiped on parse errors, and panics on an empty
//! `WGALLOWEDIP_A_CIDR_MASK`. Because the backend never reads secret keys back from a dump, this parser
//! walks the raw netlink attributes directly inside the caller's [`zeroize::Zeroizing`] receive buffer,
//! skipping private and preshared keys completely so zero secret bytes are ever copied onto the heap.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use hopak_proto::WgPublicKey;
use netlink_packet_core::{DecodeError, ErrorContext as _, NlasIterator, ParseableParametrized};
use netlink_packet_generic::GenlHeader;
use netlink_packet_wireguard::{WireguardAddressFamily, WireguardTimeSpec};

// Attribute constants from Linux `include/uapi/linux/wireguard.h`.
/// `WG_CMD_GET_DEVICE` command number.
const WG_CMD_GET_DEVICE: u8 = 0;
/// `WGDEVICE_A_PEERS`: nested array of peer attribute lists.
const WGDEVICE_A_PEERS: u16 = 8;

/// `WGPEER_A_PUBLIC_KEY`: 32-byte X25519 public key.
const WGPEER_A_PUBLIC_KEY: u16 = 1;
/// `WGPEER_A_ENDPOINT`: `sockaddr_in` (16 B) or `sockaddr_in6` (28 B).
const WGPEER_A_ENDPOINT: u16 = 4;
/// `WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL`: native-endian `u16` seconds.
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
/// `WGPEER_A_LAST_HANDSHAKE_TIME`: `__kernel_timespec` (`i64` seconds + `i64` nanoseconds).
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
/// `WGPEER_A_RX_BYTES`: native-endian `u64`.
const WGPEER_A_RX_BYTES: u16 = 7;
/// `WGPEER_A_TX_BYTES`: native-endian `u64`.
const WGPEER_A_TX_BYTES: u16 = 8;
/// `WGPEER_A_ALLOWEDIPS`: nested array of allowed-IP attribute lists.
const WGPEER_A_ALLOWEDIPS: u16 = 9;

/// `WGALLOWEDIP_A_FAMILY`: native-endian `u16` (`AF_INET` or `AF_INET6`).
const WGALLOWEDIP_A_FAMILY: u16 = 1;
/// `WGALLOWEDIP_A_IPADDR`: 4-byte IPv4 or 16-byte IPv6 address.
const WGALLOWEDIP_A_IPADDR: u16 = 2;
/// `WGALLOWEDIP_A_CIDR_MASK`: 1-byte prefix length.
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

/// Linux `AF_INET` (`include/linux/socket.h`).
const AF_INET: u16 = 2;
/// Linux `AF_INET6` (`include/linux/socket.h`).
const AF_INET6: u16 = 10;
/// `sizeof(struct sockaddr_in)` on Linux.
const SOCKADDR_IN_LEN: usize = 16;
/// `sizeof(struct sockaddr_in6)` on Linux.
const SOCKADDR_IN6_LEN: usize = 28;
/// `sizeof(struct __kernel_timespec)` on Linux.
const TIMESPEC_LEN: usize = 16;

/// One allowed-IP attribute entry from a WireGuard dump, holding no secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DumpAllowedIp {
    /// Address family attribute, if present.
    pub(crate) family: Option<WireguardAddressFamily>,
    /// IP address attribute, if present.
    pub(crate) addr: Option<IpAddr>,
    /// CIDR prefix length attribute, if present.
    pub(crate) cidr: Option<u8>,
}

/// One peer entry from a single WireGuard dump message, holding no secrets.
///
/// The kernel splits a peer with many allowed addresses across multiple dump messages; continuation
/// messages carry only `public_key` and `allowed_ips`, so the remaining fields are optional.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct DumpPeer {
    /// Peer public key (`WGPEER_A_PUBLIC_KEY`).
    pub(crate) public_key: Option<WgPublicKey>,
    /// Peer endpoint (`WGPEER_A_ENDPOINT`), if present in this message.
    pub(crate) endpoint: Option<SocketAddr>,
    /// Persistent keepalive interval (`WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL`), if present.
    pub(crate) keepalive_s: Option<u16>,
    /// Last handshake wall-clock timestamp (`WGPEER_A_LAST_HANDSHAKE_TIME`), if present.
    pub(crate) last_handshake: Option<WireguardTimeSpec>,
    /// Received byte counter (`WGPEER_A_RX_BYTES`), if present.
    pub(crate) rx_bytes: Option<u64>,
    /// Transmitted byte counter (`WGPEER_A_TX_BYTES`), if present.
    pub(crate) tx_bytes: Option<u64>,
    /// Allowed-IP entries carried by this message (`WGPEER_A_ALLOWEDIPS`).
    pub(crate) allowed_ips: Vec<DumpAllowedIp>,
}

/// One parsed `WG_CMD_GET_DEVICE` dump reply message, guaranteed to hold zero secret key bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct WireguardDump {
    /// Peers carried in this dump message.
    pub(crate) peers: Vec<DumpPeer>,
}

impl ParseableParametrized<[u8], GenlHeader> for WireguardDump {
    fn parse_with_param(buf: &[u8], header: GenlHeader) -> Result<Self, DecodeError> {
        if header.cmd != WG_CMD_GET_DEVICE {
            return Err(DecodeError::from(format!(
                "unexpected WireGuard dump command {}",
                header.cmd
            )));
        }
        let mut peers = Vec::new();
        for nla in NlasIterator::new(buf) {
            let nla = nla.context("invalid device NLA")?;
            // Skip `WGDEVICE_A_PRIVATE_KEY` and all non-peer attributes unread so private keys never
            // leave the caller's zeroized receive buffer.
            if nla.kind() == WGDEVICE_A_PEERS {
                for peer_nla in NlasIterator::new(nla.value()) {
                    let peer_nla = peer_nla.context("invalid peer list NLA")?;
                    peers.push(parse_peer(peer_nla.value())?);
                }
            }
        }
        Ok(Self { peers })
    }
}

fn parse_peer(buf: &[u8]) -> Result<DumpPeer, DecodeError> {
    let mut peer = DumpPeer::default();
    for nla in NlasIterator::new(buf) {
        let nla = nla.context("invalid peer NLA")?;
        let val = nla.value();
        match nla.kind() {
            WGPEER_A_PUBLIC_KEY => {
                let bytes: [u8; 32] = val
                    .try_into()
                    .map_err(|_err| DecodeError::from("invalid WGPEER_A_PUBLIC_KEY length"))?;
                peer.public_key = Some(WgPublicKey::from_bytes(bytes));
            }
            WGPEER_A_ENDPOINT => {
                peer.endpoint = Some(parse_endpoint(val)?);
            }
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => {
                let bytes: [u8; 2] = val.try_into().map_err(|_err| {
                    DecodeError::from("invalid WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL length")
                })?;
                peer.keepalive_s = Some(u16::from_ne_bytes(bytes));
            }
            WGPEER_A_LAST_HANDSHAKE_TIME => {
                peer.last_handshake = Some(parse_timespec(val)?);
            }
            WGPEER_A_RX_BYTES => {
                let bytes: [u8; 8] = val
                    .try_into()
                    .map_err(|_err| DecodeError::from("invalid WGPEER_A_RX_BYTES length"))?;
                peer.rx_bytes = Some(u64::from_ne_bytes(bytes));
            }
            WGPEER_A_TX_BYTES => {
                let bytes: [u8; 8] = val
                    .try_into()
                    .map_err(|_err| DecodeError::from("invalid WGPEER_A_TX_BYTES length"))?;
                peer.tx_bytes = Some(u64::from_ne_bytes(bytes));
            }
            WGPEER_A_ALLOWEDIPS => {
                for allowed_nla in NlasIterator::new(val) {
                    let allowed_nla = allowed_nla.context("invalid allowed-IP list NLA")?;
                    peer.allowed_ips.push(parse_allowed_ip(allowed_nla.value())?);
                }
            }
            // Intentionally skip `WGPEER_A_PRESHARED_KEY` (2), flags, and protocol version unread so
            // preshared keys never leave the caller's zeroized receive buffer.
            _ => {}
        }
    }
    Ok(peer)
}

fn parse_endpoint(val: &[u8]) -> Result<SocketAddr, DecodeError> {
    let family_bytes: [u8; 2] = val
        .get(0..2)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DecodeError::from("truncated WGPEER_A_ENDPOINT family"))?;
    let family = u16::from_ne_bytes(family_bytes);
    match family {
        AF_INET => {
            if val.len() != SOCKADDR_IN_LEN {
                return Err(DecodeError::from("invalid IPv4 WGPEER_A_ENDPOINT length"));
            }
            let port_bytes: [u8; 2] = val
                .get(2..4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DecodeError::from("truncated IPv4 endpoint port"))?;
            let addr_bytes: [u8; 4] = val
                .get(4..8)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DecodeError::from("truncated IPv4 endpoint address"))?;
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(addr_bytes),
                u16::from_be_bytes(port_bytes),
            )))
        }
        AF_INET6 => {
            if val.len() != SOCKADDR_IN6_LEN {
                return Err(DecodeError::from("invalid IPv6 WGPEER_A_ENDPOINT length"));
            }
            let port_bytes: [u8; 2] = val
                .get(2..4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DecodeError::from("truncated IPv6 endpoint port"))?;
            let flow_bytes: [u8; 4] = val
                .get(4..8)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DecodeError::from("truncated IPv6 endpoint flowinfo"))?;
            let addr_bytes: [u8; 16] = val
                .get(8..24)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DecodeError::from("truncated IPv6 endpoint address"))?;
            let scope_bytes: [u8; 4] = val
                .get(24..28)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| DecodeError::from("truncated IPv6 endpoint scope_id"))?;
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(addr_bytes),
                u16::from_be_bytes(port_bytes),
                u32::from_ne_bytes(flow_bytes),
                u32::from_ne_bytes(scope_bytes),
            )))
        }
        _ => Err(DecodeError::from(format!(
            "unsupported WGPEER_A_ENDPOINT address family {family}"
        ))),
    }
}

fn parse_timespec(val: &[u8]) -> Result<WireguardTimeSpec, DecodeError> {
    if val.len() != TIMESPEC_LEN {
        return Err(DecodeError::from("invalid WGPEER_A_LAST_HANDSHAKE_TIME length"));
    }
    let sec_bytes: [u8; 8] = val
        .get(0..8)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DecodeError::from("truncated handshake seconds"))?;
    let nsec_bytes: [u8; 8] = val
        .get(8..16)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| DecodeError::from("truncated handshake nanoseconds"))?;
    Ok(WireguardTimeSpec {
        seconds: i64::from_ne_bytes(sec_bytes),
        nano_seconds: i64::from_ne_bytes(nsec_bytes),
    })
}

fn parse_allowed_ip(buf: &[u8]) -> Result<DumpAllowedIp, DecodeError> {
    let mut entry = DumpAllowedIp {
        family: None,
        addr: None,
        cidr: None,
    };
    for nla in NlasIterator::new(buf) {
        let nla = nla.context("invalid allowed-IP NLA")?;
        let val = nla.value();
        match nla.kind() {
            WGALLOWEDIP_A_FAMILY => {
                let bytes: [u8; 2] = val
                    .try_into()
                    .map_err(|_err| DecodeError::from("invalid WGALLOWEDIP_A_FAMILY length"))?;
                entry.family = Some(match u16::from_ne_bytes(bytes) {
                    AF_INET => WireguardAddressFamily::Ipv4,
                    AF_INET6 => WireguardAddressFamily::Ipv6,
                    other => {
                        return Err(DecodeError::from(format!(
                            "unsupported WGALLOWEDIP_A_FAMILY {other}"
                        )));
                    }
                });
            }
            WGALLOWEDIP_A_IPADDR => {
                entry.addr = Some(match val.len() {
                    4 => {
                        let bytes: [u8; 4] = val
                            .try_into()
                            .map_err(|_err| DecodeError::from("invalid IPv4 allowed-IP length"))?;
                        IpAddr::V4(Ipv4Addr::from(bytes))
                    }
                    16 => {
                        let bytes: [u8; 16] = val
                            .try_into()
                            .map_err(|_err| DecodeError::from("invalid IPv6 allowed-IP length"))?;
                        IpAddr::V6(Ipv6Addr::from(bytes))
                    }
                    _ => return Err(DecodeError::from("invalid WGALLOWEDIP_A_IPADDR length")),
                });
            }
            WGALLOWEDIP_A_CIDR_MASK => {
                let [cidr] = val else {
                    return Err(DecodeError::from("invalid WGALLOWEDIP_A_CIDR_MASK length"));
                };
                entry.cidr = Some(*cidr);
            }
            _ => {}
        }
    }
    Ok(entry)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{NetlinkMessage, NetlinkPayload};
    use netlink_packet_generic::GenlMessage;
    use netlink_packet_wireguard::{
        WireguardAllowedIp, WireguardAllowedIpAttr, WireguardAttribute, WireguardCmd, WireguardMessage,
        WireguardPeer, WireguardPeerAttribute,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::*;

    const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
    const WGPEER_A_PRESHARED_KEY: u16 = 2;

    fn emit_wireguard_dump(attributes: Vec<WireguardAttribute>) -> Zeroizing<Vec<u8>> {
        let mut genl = GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes,
        });
        genl.set_resolved_family_id(30);
        let mut msg = NetlinkMessage::from(genl);
        msg.header.sequence_number = 42;
        msg.finalize();
        let mut buf = Zeroizing::new(vec![0_u8; msg.buffer_len()]);
        msg.serialize(&mut buf);
        buf
    }

    fn allowed_ip(addr: IpAddr, cidr: u8) -> WireguardAllowedIp {
        let family = match addr {
            IpAddr::V4(_) => WireguardAddressFamily::Ipv4,
            IpAddr::V6(_) => WireguardAddressFamily::Ipv6,
        };
        WireguardAllowedIp(vec![
            WireguardAllowedIpAttr::Family(family),
            WireguardAllowedIpAttr::IpAddr(addr),
            WireguardAllowedIpAttr::Cidr(cidr),
        ])
    }

    #[test]
    fn roundtrips_multi_peer_dump_and_retains_no_secret_key_bytes() {
        let device_secret = [0xA5_u8; 32];
        let psk_secret = [0x5A_u8; 32];
        let peer_count: u8 = if cfg!(miri) { 2 } else { 20 };
        let mut peers = Vec::new();
        for idx in 1_u8..=peer_count {
            let endpoint = if idx % 2 == 0 {
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, idx), 51821))
            } else {
                SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, u16::from(idx)),
                    51821,
                    0x0001_0203,
                    u32::from(idx),
                ))
            };
            peers.push(WireguardPeer(vec![
                WireguardPeerAttribute::PublicKey([idx; 32]),
                WireguardPeerAttribute::PresharedKey(psk_secret),
                WireguardPeerAttribute::Endpoint(endpoint),
                WireguardPeerAttribute::PersistentKeepalive(u16::from(idx) + 10),
                WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                    seconds: 1_800_000_000 + i64::from(idx),
                    nano_seconds: 123_456,
                }),
                WireguardPeerAttribute::RxBytes(u64::from(idx) * 100),
                WireguardPeerAttribute::TxBytes(u64::from(idx) * 200),
                WireguardPeerAttribute::AllowedIps(vec![
                    allowed_ip(IpAddr::V4(Ipv4Addr::new(100, 80, 7, idx)), 32),
                    allowed_ip(
                        IpAddr::V6(Ipv6Addr::new(0xFD00, 1, 0, 0, 0, 0, 0, u16::from(idx))),
                        128,
                    ),
                ]),
            ]));
        }

        let mut wire = emit_wireguard_dump(vec![
            WireguardAttribute::IfName("hpk0".into()),
            WireguardAttribute::PrivateKey(device_secret),
            WireguardAttribute::ListenPort(51821),
            WireguardAttribute::Peers(peers),
        ]);
        // Confirm the wire datagram really carried both secrets before parsing.
        assert!(wire.windows(32).any(|w| w == device_secret));
        assert!(wire.windows(32).any(|w| w == psk_secret));

        let parsed = NetlinkMessage::<GenlMessage<WireguardDump>>::deserialize(&wire).unwrap();
        wire.as_mut_slice().zeroize();
        // After wiping the receive buffer, zero secret bytes remain in it.
        assert!(!wire.windows(32).any(|w| w == device_secret));
        assert!(!wire.windows(32).any(|w| w == psk_secret));

        let NetlinkPayload::InnerMessage(genl) = parsed.payload else {
            panic!("expected inner generic netlink message");
        };
        let dump = genl.payload;
        assert_eq!(dump.peers.len(), usize::from(peer_count));
        // Debug output of parsed dump carries zero secret key material.
        let dbg = format!("{dump:?}");
        assert!(!dbg.contains("165, 165, 165"), "{dbg}");
        assert!(!dbg.contains("90, 90, 90"), "{dbg}");

        for (i, peer) in dump.peers.iter().enumerate() {
            let idx = u8::try_from(i + 1).unwrap();
            assert_eq!(peer.public_key, Some(WgPublicKey::from_bytes([idx; 32])));
            assert_eq!(peer.keepalive_s, Some(u16::from(idx) + 10));
            assert_eq!(peer.rx_bytes, Some(u64::from(idx) * 100));
            assert_eq!(peer.tx_bytes, Some(u64::from(idx) * 200));
            assert_eq!(
                peer.last_handshake,
                Some(WireguardTimeSpec {
                    seconds: 1_800_000_000 + i64::from(idx),
                    nano_seconds: 123_456,
                })
            );
            if idx % 2 == 0 {
                assert_eq!(
                    peer.endpoint,
                    Some(SocketAddr::V4(SocketAddrV4::new(
                        Ipv4Addr::new(192, 0, 2, idx),
                        51821
                    )))
                );
            } else {
                assert_eq!(
                    peer.endpoint,
                    Some(SocketAddr::V6(SocketAddrV6::new(
                        Ipv6Addr::new(0xFE80, 0, 0, 0, 0, 0, 0, u16::from(idx)),
                        51821,
                        0x0001_0203,
                        u32::from(idx),
                    )))
                );
            }
            assert_eq!(peer.allowed_ips.len(), 2);
        }
    }

    #[test]
    fn empty_cidr_mask_and_malformed_attributes_return_err_without_panicking() {
        // Construct a raw allowed-IP NLA with an empty WGALLOWEDIP_A_CIDR_MASK (nla_len=4, type=3),
        // which used to panic on `payload[0]` inside `netlink-packet-wireguard` (ISSUES #39).
        let empty_cidr_nla: [u8; 4] = [4, 0, 3, 0];
        let err = parse_allowed_ip(&empty_cidr_nla).unwrap_err();
        assert!(err.to_string().contains("CIDR"), "{err}");

        // Truncated endpoint, wrong-length IPv4/IPv6 endpoints, and unknown family all return Err.
        let _err = parse_endpoint(&[2]).unwrap_err();
        let _err = parse_endpoint(&[2, 0, 0, 0]).unwrap_err();
        let _err = parse_endpoint(&[10, 0, 0, 0, 0, 0, 0, 0]).unwrap_err();
        let _err = parse_endpoint(&[99, 0, 0, 0, 0, 0, 0, 0]).unwrap_err();

        // Mid-parse error after PrivateKey and PresharedKey still lets the Zeroizing buffer wipe cleanly.
        let device_secret = [0xC3_u8; 32];
        let psk_secret = [0x3C_u8; 32];
        let mut raw = Vec::new();
        // WGDEVICE_A_PRIVATE_KEY (len = 4 + 32 = 36, type = 3)
        raw.extend_from_slice(&36_u16.to_ne_bytes());
        raw.extend_from_slice(&WGDEVICE_A_PRIVATE_KEY.to_ne_bytes());
        raw.extend_from_slice(&device_secret);
        // WGDEVICE_A_PEERS containing one peer with PSK followed by a malformed 1-byte RX_BYTES NLA.
        let mut peer_attrs = Vec::new();
        peer_attrs.extend_from_slice(&36_u16.to_ne_bytes());
        peer_attrs.extend_from_slice(&WGPEER_A_PRESHARED_KEY.to_ne_bytes());
        peer_attrs.extend_from_slice(&psk_secret);
        // Malformed WGPEER_A_RX_BYTES (len = 5, 1 payload byte + 3 padding bytes)
        peer_attrs.extend_from_slice(&5_u16.to_ne_bytes());
        peer_attrs.extend_from_slice(&WGPEER_A_RX_BYTES.to_ne_bytes());
        peer_attrs.extend_from_slice(&[0xFF, 0, 0, 0]);
        let mut peer_entry = Vec::new();
        let entry_len = u16::try_from(4 + peer_attrs.len()).unwrap();
        peer_entry.extend_from_slice(&entry_len.to_ne_bytes());
        peer_entry.extend_from_slice(&0x8000_u16.to_ne_bytes());
        peer_entry.extend_from_slice(&peer_attrs);
        let peers_len = u16::try_from(4 + peer_entry.len()).unwrap();
        raw.extend_from_slice(&peers_len.to_ne_bytes());
        raw.extend_from_slice(&(WGDEVICE_A_PEERS | 0x8000).to_ne_bytes());
        raw.extend_from_slice(&peer_entry);

        let mut buf = Zeroizing::new(raw);
        let header = GenlHeader {
            cmd: WG_CMD_GET_DEVICE,
            version: 1,
        };
        let outcome = WireguardDump::parse_with_param(&buf, header);
        buf.as_mut_slice().zeroize();
        assert!(outcome.is_err(), "{outcome:?}");
        assert!(!buf.windows(32).any(|w| w == device_secret));
        assert!(!buf.windows(32).any(|w| w == psk_secret));
    }
}
