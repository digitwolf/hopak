//! Unit, property-style round-trip, hostile-input, and end-to-end TUN fd tests for
//! `Framing::VirtioNetV1` TCP GSO segmentation, partial checksum completion, and bounded TCP GRO
//! coalescing.
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "workspace member integration test"
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::time::Duration;

use hopak_core::{DeviceId, DeviceSpec, IpNet, PeerOp, WgBackend};
use hopak_quinn::tun::{
    GRO_MAX_PACKET_LEN, GroCoalescer, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_ECN,
    VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_LEN,
    VirtioNetHdr, decode_virtio_frame, finalize_partial_checksum,
};
use hopak_quinn::{CertMode, CongestionKind, Framing, PqKem, PqSig, QuinnBackend, QuinnSettings, TunOpener};
use hopak_trust::WgSecretKey;
use tokio::time::timeout;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;
const TCP_ECE: u8 = 0x40;
const TCP_CWR: u8 = 0x80;

/// Independent RFC 1071 ones'-complement checksum over a list of byte slices.
fn ref_checksum(slices: &[&[u8]]) -> u16 {
    let mut sum = 0_u32;
    for slice in slices {
        let mut i = 0_usize;
        while i + 1 < slice.len() {
            sum += u32::from(u16::from_be_bytes([slice[i], slice[i + 1]]));
            i += 2;
        }
        if i < slice.len() {
            sum += u32::from(u16::from_be_bytes([slice[i], 0]));
        }
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    #[expect(clippy::cast_possible_truncation, reason = "folded sum fits in u16")]
    let folded = sum as u16;
    !folded
}

fn ref_ipv4_hdr_valid(pkt: &[u8]) -> bool {
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    ref_checksum(&[&pkt[..ihl]]) == 0
}

fn ref_tcp_v4_valid(pkt: &[u8]) -> bool {
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    let tcp_len = u16::try_from(pkt.len() - ihl).expect("tcp fits u16");
    let mut pseudo = [0_u8; 12];
    pseudo[0..4].copy_from_slice(&pkt[12..16]);
    pseudo[4..8].copy_from_slice(&pkt[16..20]);
    pseudo[8] = 0;
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());
    ref_checksum(&[&pseudo, &pkt[ihl..]]) == 0
}

fn ref_tcp_v6_valid(pkt: &[u8]) -> bool {
    let tcp_len = u32::try_from(pkt.len() - 40).expect("tcp fits u32");
    let mut pseudo = [0_u8; 40];
    pseudo[0..16].copy_from_slice(&pkt[8..24]);
    pseudo[16..32].copy_from_slice(&pkt[24..40]);
    pseudo[32..36].copy_from_slice(&tcp_len.to_be_bytes());
    pseudo[39] = 6;
    ref_checksum(&[&pseudo, &pkt[40..]]) == 0
}

fn pseudo_sum_raw_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, len: u16) -> u16 {
    let mut pseudo = [0_u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = proto;
    pseudo[10..12].copy_from_slice(&len.to_be_bytes());
    !ref_checksum(&[&pseudo])
}

fn pseudo_sum_raw_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, len: u32) -> u16 {
    let mut pseudo = [0_u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&len.to_be_bytes());
    pseudo[39] = proto;
    !ref_checksum(&[&pseudo])
}

struct TcpV4Params<'a> {
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ip_id: u16,
    df: bool,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    ip_opts: &'a [u8],
    tcp_opts: &'a [u8],
    payload: &'a [u8],
}

fn build_tcp_v4_packet(p: &TcpV4Params<'_>) -> Vec<u8> {
    assert_eq!(p.ip_opts.len() % 4, 0);
    assert_eq!(p.tcp_opts.len() % 4, 0);
    let ihl = 20 + p.ip_opts.len();
    let tcp_hdr_len = 20 + p.tcp_opts.len();
    let total_len = ihl + tcp_hdr_len + p.payload.len();
    let total_u16 = u16::try_from(total_len).unwrap_or(0);
    let ihl_words = u8::try_from(ihl / 4).expect("ihl words");
    let data_off = u8::try_from(tcp_hdr_len / 4).expect("tcp words") << 4;

    let mut pkt = vec![0_u8; total_len];
    pkt[0] = 0x40 | ihl_words;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&total_u16.to_be_bytes());
    pkt[4..6].copy_from_slice(&p.ip_id.to_be_bytes());
    let frag: u16 = if p.df { 0x4000 } else { 0x0000 };
    pkt[6..8].copy_from_slice(&frag.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&p.src.octets());
    pkt[16..20].copy_from_slice(&p.dst.octets());
    pkt[20..ihl].copy_from_slice(p.ip_opts);
    let ip_csum = ref_checksum(&[&pkt[..ihl]]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[ihl..ihl + 2].copy_from_slice(&p.src_port.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&p.dst_port.to_be_bytes());
    pkt[ihl + 4..ihl + 8].copy_from_slice(&p.seq.to_be_bytes());
    pkt[ihl + 8..ihl + 12].copy_from_slice(&p.ack.to_be_bytes());
    pkt[ihl + 12] = data_off;
    pkt[ihl + 13] = p.flags;
    pkt[ihl + 14..ihl + 16].copy_from_slice(&p.window.to_be_bytes());
    pkt[ihl + 20..ihl + tcp_hdr_len].copy_from_slice(p.tcp_opts);
    pkt[ihl + tcp_hdr_len..].copy_from_slice(p.payload);

    if let Ok(tcp_len_u16) = u16::try_from(tcp_hdr_len + p.payload.len()) {
        let mut pseudo = [0_u8; 12];
        pseudo[0..4].copy_from_slice(&p.src.octets());
        pseudo[4..8].copy_from_slice(&p.dst.octets());
        pseudo[9] = 6;
        pseudo[10..12].copy_from_slice(&tcp_len_u16.to_be_bytes());
        let tcp_csum = ref_checksum(&[&pseudo, &pkt[ihl..]]);
        pkt[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());
    }
    pkt
}

struct TcpV6Params<'a> {
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    tcp_opts: &'a [u8],
    payload: &'a [u8],
}

fn build_tcp_v6_packet(p: &TcpV6Params<'_>) -> Vec<u8> {
    assert_eq!(p.tcp_opts.len() % 4, 0);
    let tcp_hdr_len = 20 + p.tcp_opts.len();
    let tcp_total = tcp_hdr_len + p.payload.len();
    let pay_u16 = u16::try_from(tcp_total).unwrap_or(0);
    let data_off = u8::try_from(tcp_hdr_len / 4).expect("tcp words") << 4;

    let mut pkt = vec![0_u8; 40 + tcp_total];
    pkt[0..4].copy_from_slice(&[0x60, 0x00, 0x12, 0x34]);
    pkt[4..6].copy_from_slice(&pay_u16.to_be_bytes());
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&p.src.octets());
    pkt[24..40].copy_from_slice(&p.dst.octets());

    pkt[40..42].copy_from_slice(&p.src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&p.dst_port.to_be_bytes());
    pkt[44..48].copy_from_slice(&p.seq.to_be_bytes());
    pkt[48..52].copy_from_slice(&p.ack.to_be_bytes());
    pkt[52] = data_off;
    pkt[53] = p.flags;
    pkt[54..56].copy_from_slice(&p.window.to_be_bytes());
    pkt[60..40 + tcp_hdr_len].copy_from_slice(p.tcp_opts);
    pkt[40 + tcp_hdr_len..].copy_from_slice(p.payload);

    let tcp_len_u32 = u32::try_from(tcp_total).expect("u32");
    let mut pseudo = [0_u8; 40];
    pseudo[0..16].copy_from_slice(&p.src.octets());
    pseudo[16..32].copy_from_slice(&p.dst.octets());
    pseudo[32..36].copy_from_slice(&tcp_len_u32.to_be_bytes());
    pseudo[39] = 6;
    let tcp_csum = ref_checksum(&[&pseudo, &pkt[40..]]);
    pkt[56..58].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

fn wrap_virtio(hdr: VirtioNetHdr, ip_pkt: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(VIRTIO_NET_HDR_LEN + ip_pkt.len());
    out.extend_from_slice(&hdr.to_bytes());
    out.extend_from_slice(ip_pkt);
    out
}

fn prng_bytes(state: &mut u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        *state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        out.push((*state >> 56) as u8);
    }
    out
}

#[test]
fn gso_tcpv4_segments_checksums_seq_ids_and_flags() {
    let mut seed = 0x1234_5678_9ABC_DEF0_u64;
    let payload = prng_bytes(&mut seed, 4 * 1360 + 517);
    let ip_opts = [0x01, 0x01, 0x01, 0x01];
    let tcp_opts = [0x01, 0x01, 0x08, 0x0A, 0, 1, 2, 3, 4, 5, 6, 7];
    let base_seq = u32::MAX - 2000;
    let base_id = u16::MAX - 1;
    let super_ip = build_tcp_v4_packet(&TcpV4Params {
        src: Ipv4Addr::new(192, 0, 2, 10),
        dst: Ipv4Addr::new(198, 51, 100, 20),
        src_port: 44_321,
        dst_port: 5201,
        ip_id: base_id,
        df: true,
        seq: base_seq,
        ack: 99_001,
        flags: TCP_ACK | TCP_PSH | TCP_FIN | TCP_CWR,
        window: 65_000,
        ip_opts: &ip_opts,
        tcp_opts: &tcp_opts,
        payload: &payload,
    });
    let vhdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: u16::try_from(24 + 32).expect("hdr_len"),
        gso_size: 1360,
        csum_start: 24,
        csum_offset: 16,
    };
    let frame = wrap_virtio(vhdr, &super_ip);

    let mut segs = Vec::new();
    decode_virtio_frame(&frame, &mut |pkt| segs.push(pkt));
    assert_eq!(segs.len(), 5);

    let mut reassembled = Vec::new();
    for (idx, seg) in segs.iter().enumerate() {
        assert!(ref_ipv4_hdr_valid(seg), "seg {idx} invalid IPv4 header checksum");
        assert!(ref_tcp_v4_valid(seg), "seg {idx} invalid TCP checksum");
        let expected_pay = if idx < 4 { 1360 } else { 517 };
        assert_eq!(seg.len(), 24 + 32 + expected_pay);
        assert_eq!(
            u16::from_be_bytes([seg[2], seg[3]]),
            u16::try_from(seg.len()).expect("u16")
        );
        assert_eq!(
            u16::from_be_bytes([seg[4], seg[5]]),
            base_id.wrapping_add(u16::try_from(idx).expect("u16"))
        );
        let expected_seq = base_seq.wrapping_add(u32::try_from(idx * 1360).expect("u32"));
        assert_eq!(
            u32::from_be_bytes([seg[28], seg[29], seg[30], seg[31]]),
            expected_seq
        );
        let flags = seg[24 + 13];
        assert_eq!(flags & TCP_CWR != 0, idx == 0, "CWR only on first segment");
        assert_eq!(flags & TCP_PSH != 0, idx == 4, "PSH only on last segment");
        assert_eq!(flags & TCP_FIN != 0, idx == 4, "FIN only on last segment");
        assert_ne!(flags & TCP_ACK, 0);
        reassembled.extend_from_slice(&seg[56..]);
    }
    assert_eq!(reassembled, payload);
}

#[test]
fn gso_tcpv6_segments_checksums_seq_and_flags() {
    let mut seed = 0xCAFE_BABE_1111_2222_u64;
    let payload = prng_bytes(&mut seed, 3 * 1340 + 19);
    let tcp_opts = [0x01, 0x01, 0x08, 0x0A, 1, 2, 3, 4, 5, 6, 7, 8];
    let base_seq = u32::MAX - 1500;
    let super_ip = build_tcp_v6_packet(&TcpV6Params {
        src: Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1),
        dst: Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 2),
        src_port: 12_345,
        dst_port: 8443,
        seq: base_seq,
        ack: 4242,
        flags: TCP_ACK | TCP_PSH | TCP_FIN,
        window: 32_768,
        tcp_opts: &tcp_opts,
        payload: &payload,
    });
    let vhdr = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
        hdr_len: 72,
        gso_size: 1340,
        csum_start: 40,
        csum_offset: 16,
    };
    let frame = wrap_virtio(vhdr, &super_ip);

    let mut segs = Vec::new();
    decode_virtio_frame(&frame, &mut |pkt| segs.push(pkt));
    assert_eq!(segs.len(), 4);

    let mut reassembled = Vec::new();
    for (idx, seg) in segs.iter().enumerate() {
        assert!(ref_tcp_v6_valid(seg), "seg {idx} invalid IPv6 TCP checksum");
        let expected_pay = if idx < 3 { 1340 } else { 19 };
        assert_eq!(seg.len(), 40 + 32 + expected_pay);
        assert_eq!(
            u16::from_be_bytes([seg[4], seg[5]]),
            u16::try_from(32 + expected_pay).expect("u16")
        );
        let expected_seq = base_seq.wrapping_add(u32::try_from(idx * 1340).expect("u32"));
        assert_eq!(
            u32::from_be_bytes([seg[44], seg[45], seg[46], seg[47]]),
            expected_seq
        );
        let flags = seg[40 + 13];
        assert_eq!(flags & TCP_PSH != 0, idx == 3);
        assert_eq!(flags & TCP_FIN != 0, idx == 3);
        reassembled.extend_from_slice(&seg[72..]);
    }
    assert_eq!(reassembled, payload);
}

#[test]
fn gso_and_gro_ipv6_with_destination_options_extension_header_roundtrip() {
    let mut seed = 0x5555_AAAA_1234_5678_u64;
    let payload = prng_bytes(&mut seed, 3 * 1200 + 77);
    let src = Ipv6Addr::new(0x2001, 0x0DB8, 0, 2, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0x0DB8, 0, 2, 0, 0, 0, 2);
    // 8-byte Destination Options extension header (next_hdr = 6 TCP, hdr_ext_len = 0 -> 8 bytes).
    let ext_hdr = [6_u8, 0, 1, 4, 0, 0, 0, 0];
    let tcp_total = 20 + payload.len();
    let v6_pay_len = u16::try_from(ext_hdr.len() + tcp_total).expect("u16");

    let mut pkt = vec![0_u8; 40 + ext_hdr.len() + tcp_total];
    pkt[0..4].copy_from_slice(&[0x60, 0x00, 0x00, 0x01]);
    pkt[4..6].copy_from_slice(&v6_pay_len.to_be_bytes());
    pkt[6] = 60; // Destination Options extension header
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..48].copy_from_slice(&ext_hdr);
    let t = 48;
    pkt[t..t + 2].copy_from_slice(&40_001_u16.to_be_bytes());
    pkt[t + 2..t + 4].copy_from_slice(&443_u16.to_be_bytes());
    pkt[t + 4..t + 8].copy_from_slice(&500_u32.to_be_bytes());
    pkt[t + 8..t + 12].copy_from_slice(&900_u32.to_be_bytes());
    pkt[t + 12] = 0x50;
    pkt[t + 13] = TCP_ACK | TCP_PSH;
    pkt[t + 14..t + 16].copy_from_slice(&65_000_u16.to_be_bytes());
    pkt[t + 20..].copy_from_slice(&payload);

    let super_frame = wrap_virtio(
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 68,
            gso_size: 1200,
            csum_start: 48,
            csum_offset: 16,
        },
        &pkt,
    );

    let mut segs = Vec::new();
    decode_virtio_frame(&super_frame, &mut |seg| segs.push(seg));
    assert_eq!(segs.len(), 4);
    for (idx, seg) in segs.iter().enumerate() {
        assert_eq!(seg[6], 60);
        assert_eq!(&seg[40..48], &ext_hdr);
        let seg_tcp_len = u32::try_from(seg.len() - 48).expect("u32");
        let mut pseudo = [0_u8; 40];
        pseudo[0..16].copy_from_slice(&src.octets());
        pseudo[16..32].copy_from_slice(&dst.octets());
        pseudo[32..36].copy_from_slice(&seg_tcp_len.to_be_bytes());
        pseudo[39] = 6;
        assert_eq!(ref_checksum(&[&pseudo, &seg[48..]]), 0, "seg {idx} TCP csum");
    }

    let mut gro = GroCoalescer::new();
    let mut frames = Vec::new();
    for seg in &segs {
        gro.push(seg, &mut |f| frames.push(f.to_vec()));
    }
    gro.flush_all(&mut |f| frames.push(f.to_vec()));
    assert_eq!(frames.len(), 1);
    let mut roundtripped = Vec::new();
    decode_virtio_frame(&frames[0], &mut |seg| roundtripped.push(seg));
    assert_eq!(roundtripped, segs);
}

#[test]
fn gso_none_completes_partial_checksums_for_tcp_and_udp_v4_v6() {
    let src4 = Ipv4Addr::new(192, 0, 2, 1);
    let dst4 = Ipv4Addr::new(198, 51, 100, 2);
    let mut tcp4 = build_tcp_v4_packet(&TcpV4Params {
        src: src4,
        dst: dst4,
        src_port: 1000,
        dst_port: 2000,
        ip_id: 7,
        df: true,
        seq: 100,
        ack: 200,
        flags: TCP_ACK | TCP_PSH,
        window: 8192,
        ip_opts: &[],
        tcp_opts: &[],
        payload: b"hello partial tcp v4!",
    });
    let expected_tcp4 = tcp4.clone();
    // Replace full checksum with kernel CHECKSUM_PARTIAL seed (un-inverted pseudo-header sum).
    let pseudo4 = pseudo_sum_raw_v4(src4, dst4, 6, u16::try_from(tcp4.len() - 20).expect("u16"));
    tcp4[20 + 16..20 + 18].copy_from_slice(&pseudo4.to_be_bytes());
    let vhdr4 = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: VIRTIO_NET_HDR_GSO_NONE,
        hdr_len: 40,
        gso_size: 0,
        csum_start: 20,
        csum_offset: 16,
    };
    let mut out = Vec::new();
    decode_virtio_frame(&wrap_virtio(vhdr4, &tcp4), &mut |pkt| out.push(pkt));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].as_ref(), expected_tcp4.as_slice());

    // IPv6 UDP with zero-checksum folding to 0xFFFF.
    let src6 = Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 10);
    let dst6 = Ipv6Addr::new(0x2001, 0x0DB8, 0, 0, 0, 0, 0, 20);
    let mut udp6 = vec![0_u8; 40 + 8 + 2];
    udp6[0] = 0x60;
    udp6[4..6].copy_from_slice(&10_u16.to_be_bytes());
    udp6[6] = 17;
    udp6[7] = 64;
    udp6[8..24].copy_from_slice(&src6.octets());
    udp6[24..40].copy_from_slice(&dst6.octets());
    udp6[40..42].copy_from_slice(&5000_u16.to_be_bytes());
    udp6[42..44].copy_from_slice(&5001_u16.to_be_bytes());
    udp6[44..46].copy_from_slice(&10_u16.to_be_bytes());
    // Choose payload 2 bytes so full ones'-complement sum equals 0xFFFF -> !0xFFFF == 0x0000 -> 0xFFFF.
    let pseudo6 = pseudo_sum_raw_v6(src6, dst6, 17, 10);
    udp6[46..48].copy_from_slice(&pseudo6.to_be_bytes());
    let partial_without_payload = ref_checksum(&[&udp6[40..48]]);
    // Set payload word = partial_without_payload so sum(words) + payload == 0xFFFF.
    udp6[48..50].copy_from_slice(&partial_without_payload.to_be_bytes());
    assert!(finalize_partial_checksum(&mut udp6, 40, 6));
    assert_eq!(
        u16::from_be_bytes([udp6[46], udp6[47]]),
        0xFFFF,
        "UDP checksum of 0x0000 must encode as 0xFFFF"
    );
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

fn build_roundtrip_super_frame(case: usize, rng: &mut u64) -> (Vec<u8>, u8, usize, usize) {
    let is_v6 = (case & 1) != 0;
    let mss = 64 + usize::try_from(next_u64(rng) % 1340).expect("usize");
    let seg_target = 1 + usize::try_from(next_u64(rng) % 24).expect("usize");
    let tail = usize::try_from(next_u64(rng) % u64::try_from(mss).expect("u64")).expect("usize");
    let total_pay = (seg_target * mss + tail).clamp(1, GRO_MAX_PACKET_LEN - 100);
    let payload = prng_bytes(rng, total_pay);
    let tcp_opts: &[u8] = if (case & 2) != 0 {
        &[0x01, 0x01, 0x08, 0x0A, 10, 20, 30, 40, 50, 60, 70, 80]
    } else {
        &[]
    };
    let ip_opts: &[u8] = if !is_v6 && (case & 4) != 0 {
        &[0x01, 0x01, 0x01, 0x01]
    } else {
        &[]
    };
    #[expect(clippy::cast_possible_truncation, reason = "deterministic test PRNG")]
    let base_seq = next_u64(rng) as u32;
    #[expect(clippy::cast_possible_truncation, reason = "deterministic test PRNG")]
    let ack = next_u64(rng) as u32;
    #[expect(clippy::cast_possible_truncation, reason = "deterministic test PRNG")]
    let ip_id = next_u64(rng) as u16;
    let mut flags = TCP_ACK;
    if (case & 8) != 0 {
        flags |= TCP_PSH;
    }
    if (case & 16) != 0 {
        flags |= TCP_FIN;
    }
    if (case & 32) != 0 {
        flags |= TCP_ECE;
    }

    if is_v6 {
        let ip = build_tcp_v6_packet(&TcpV6Params {
            src: Ipv6Addr::new(0x2001, 0x0DB8, 0, 1, 0, 0, 0, 1),
            dst: Ipv6Addr::new(0x2001, 0x0DB8, 0, 1, 0, 0, 0, 2),
            src_port: 40_000,
            dst_port: 443,
            seq: base_seq,
            ack,
            flags,
            window: 64_240,
            tcp_opts,
            payload: &payload,
        });
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: u16::try_from(40 + 20 + tcp_opts.len()).expect("u16"),
            gso_size: u16::try_from(mss).expect("u16"),
            csum_start: 40,
            csum_offset: 16,
        };
        (wrap_virtio(hdr, &ip), VIRTIO_NET_HDR_GSO_TCPV6, 40, mss)
    } else {
        let ip = build_tcp_v4_packet(&TcpV4Params {
            src: Ipv4Addr::new(192, 0, 2, 1),
            dst: Ipv4Addr::new(203, 0, 113, 9),
            src_port: 33_333,
            dst_port: 5201,
            ip_id,
            df: true,
            seq: base_seq,
            ack,
            flags,
            window: 64_240,
            ip_opts,
            tcp_opts,
            payload: &payload,
        });
        let ihl = 20 + ip_opts.len();
        let hdr = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: u16::try_from(ihl + 20 + tcp_opts.len()).expect("u16"),
            gso_size: u16::try_from(mss).expect("u16"),
            csum_start: u16::try_from(ihl).expect("u16"),
            csum_offset: 16,
        };
        (wrap_virtio(hdr, &ip), VIRTIO_NET_HDR_GSO_TCPV4, ihl, mss)
    }
}

#[test]
fn property_segment_coalesce_segment_roundtrip_is_byte_identical() {
    let mut rng = 0x0BAD_F00D_DEAD_BEEF_u64;

    for case in 0..160_usize {
        let (super_frame, gso_type, tcp_off, mss) = build_roundtrip_super_frame(case, &mut rng);

        // 1. Segment super-packet into MTU-sized packets.
        let mut original_segs = Vec::new();
        decode_virtio_frame(&super_frame, &mut |pkt| original_segs.push(pkt));
        assert!(!original_segs.is_empty(), "case {case} produced zero segments");

        // 2. Coalesce those packets through GroCoalescer.
        let mut gro = GroCoalescer::new();
        let mut coalesced_frames: Vec<Vec<u8>> = Vec::new();
        for seg in &original_segs {
            gro.push(seg, &mut |frame| coalesced_frames.push(frame.to_vec()));
        }
        gro.flush_all(&mut |frame| coalesced_frames.push(frame.to_vec()));
        assert_eq!(gro.active_flows(), 0);
        assert_eq!(
            coalesced_frames.len(),
            1,
            "case {case}: all {} segments should coalesce into 1 super-packet",
            original_segs.len()
        );
        let parsed_vhdr = VirtioNetHdr::parse(&coalesced_frames[0]).expect("vhdr");
        if original_segs.len() > 1 {
            assert_eq!(parsed_vhdr.gso_type, gso_type);
            assert_eq!(parsed_vhdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(parsed_vhdr.gso_size, u16::try_from(mss).expect("u16"));
            assert_eq!(parsed_vhdr.csum_start, u16::try_from(tcp_off).expect("u16"));
            assert_eq!(parsed_vhdr.csum_offset, 16);
        } else {
            assert_eq!(parsed_vhdr, VirtioNetHdr::NONE);
        }

        // 3. Re-segment the coalesced frame and verify 100% byte-for-byte identity.
        let mut roundtripped_segs = Vec::new();
        decode_virtio_frame(&coalesced_frames[0], &mut |pkt| roundtripped_segs.push(pkt));
        assert_eq!(roundtripped_segs, original_segs, "case {case} roundtrip mismatch");
    }
}

#[test]
fn gro_respects_boundaries_fifo_order_fixed_zero_id_and_bounded_flows() {
    let mut gro = GroCoalescer::with_max_flows(2);
    let mut emitted: Vec<Vec<u8>> = Vec::new();
    let payload_a = [0xAA_u8; 500];
    let payload_b = [0xBB_u8; 500];

    // Fixed-zero IPv4 ID with DF=1 (Linux RFC 6864 atomic IDs) coalesces cleanly.
    for i in 0_u32..4 {
        let pkt = build_tcp_v4_packet(&TcpV4Params {
            src: Ipv4Addr::new(192, 0, 2, 1),
            dst: Ipv4Addr::new(198, 51, 100, 1),
            src_port: 1000,
            dst_port: 80,
            ip_id: 0,
            df: true,
            seq: 1000 + i * 500,
            ack: 50,
            flags: TCP_ACK,
            window: 65_535,
            ip_opts: &[],
            tcp_opts: &[],
            payload: &payload_a,
        });
        gro.push(&pkt, &mut |f| emitted.push(f.to_vec()));
    }
    assert_eq!(gro.active_flows(), 1);
    assert_eq!(emitted, Vec::<Vec<u8>>::new());

    // A bare SYN/RST/ACK on the same 4-tuple flushes buffered data BEFORE the control packet (FIFO).
    let rst = build_tcp_v4_packet(&TcpV4Params {
        src: Ipv4Addr::new(192, 0, 2, 1),
        dst: Ipv4Addr::new(198, 51, 100, 1),
        src_port: 1000,
        dst_port: 80,
        ip_id: 0,
        df: true,
        seq: 3000,
        ack: 50,
        flags: TCP_RST | TCP_ACK,
        window: 65_535,
        ip_opts: &[],
        tcp_opts: &[],
        payload: &[],
    });
    gro.push(&rst, &mut |f| emitted.push(f.to_vec()));
    assert_eq!(gro.active_flows(), 0);
    assert_eq!(emitted.len(), 2);
    assert_eq!(
        VirtioNetHdr::parse(&emitted[0]).expect("hdr").gso_type,
        VIRTIO_NET_HDR_GSO_TCPV4
    );
    assert_eq!(
        VirtioNetHdr::parse(&emitted[1]).expect("hdr").gso_type,
        VIRTIO_NET_HDR_GSO_NONE
    );
    assert_eq!(&emitted[1][VIRTIO_NET_HDR_LEN..], rst.as_slice());

    // Bounded flow table (max_flows = 2) with 3 concurrent flows evicts oldest cleanly.
    emitted.clear();
    for port in [2001_u16, 2002, 2003] {
        let pkt = build_tcp_v4_packet(&TcpV4Params {
            src: Ipv4Addr::new(192, 0, 2, 2),
            dst: Ipv4Addr::new(198, 51, 100, 2),
            src_port: port,
            dst_port: 443,
            ip_id: 1,
            df: true,
            seq: 1,
            ack: 1,
            flags: TCP_ACK,
            window: 8192,
            ip_opts: &[],
            tcp_opts: &[],
            payload: &payload_b,
        });
        gro.push(&pkt, &mut |f| emitted.push(f.to_vec()));
        assert!(gro.active_flows() <= 2);
    }
    assert_eq!(emitted.len(), 1, "3rd flow must evict and flush 1st flow");
    gro.flush_all(&mut |f| emitted.push(f.to_vec()));
    assert_eq!(emitted.len(), 3);
    assert_eq!(gro.active_flows(), 0);

    // Mid-chain SYN never coalesces.
    emitted.clear();
    let syn = build_tcp_v4_packet(&TcpV4Params {
        src: Ipv4Addr::new(192, 0, 2, 3),
        dst: Ipv4Addr::new(198, 51, 100, 3),
        src_port: 9000,
        dst_port: 443,
        ip_id: 1,
        df: true,
        seq: 1,
        ack: 0,
        flags: TCP_SYN,
        window: 8192,
        ip_opts: &[],
        tcp_opts: &[],
        payload: b"tfo",
    });
    gro.push(&syn, &mut |f| emitted.push(f.to_vec()));
    assert_eq!(emitted.len(), 1);
    assert_eq!(gro.active_flows(), 0);
}

#[test]
fn hostile_and_malformed_virtio_frames_never_panic() {
    let mut gro = GroCoalescer::new();
    let cases: &[&[u8]] = &[
        &[],
        &[0_u8; 9],
        &[0_u8; 10],
        &[1, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0x45],
        &[0, 1, 40, 0, 100, 0, 20, 0, 16, 0, 0x40, 0, 0, 40],
        &[0, 4, 60, 0, 100, 0, 40, 0, 16, 0, 0x60, 0, 0, 0, 0, 10, 6, 64],
    ];
    for raw in cases {
        decode_virtio_frame(raw, &mut |_pkt| {});
        gro.push(raw, &mut |_frame| {});
    }
    gro.flush_all(&mut |_frame| {});
}

async fn open_virtio_backend(seed: u8) -> (QuinnBackend, UnixDatagram, hopak_proto::WgPublicKey) {
    let (app, tun) = UnixDatagram::pair().expect("unix dgram pair");
    app.set_nonblocking(true).expect("nonblocking");
    let fd_slot = Arc::new(std::sync::Mutex::new(Some(OwnedFd::from(tun))));
    let opener: TunOpener = Arc::new(move |_ifname, _mtu| {
        let fd = fd_slot
            .lock()
            .expect("fd lock")
            .take()
            .expect("opener called once");
        Ok((fd, Framing::VirtioNetV1))
    });
    let settings = QuinnSettings {
        cert_mode: CertMode::SelfIssued,
        pq_kem: PqKem::X25519MlKem768,
        pq_sig: PqSig::MlDsa65,
        congestion: CongestionKind::Unconstrained,
        owner_ca: None,
        bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        ..QuinnSettings::default()
    };
    let sk = WgSecretKey::from_bytes(&[seed; 32]);
    let pk = sk.public_key();
    let mut backend = QuinnBackend::open(DeviceId::Mesh, settings, Some(opener)).expect("open backend");
    backend
        .configure(&DeviceSpec {
            device: DeviceId::Mesh,
            private_key: sk,
            listen_port: 0,
            mtu: 1420,
        })
        .await
        .expect("configure backend");
    (backend, app, pk)
}

#[tokio::test]
async fn virtio_net_v1_end_to_end_over_tun_fd_segments_and_delivers() {
    let (mut back_a, a_app, pk_a) = open_virtio_backend(0xA1).await;
    let (mut back_b, b_app, pk_b) = open_virtio_backend(0xB2).await;
    back_a.pin_peer_spki(pk_b, back_b.local_spki_commit().expect("B spki"));
    back_b.pin_peer_spki(pk_a, back_a.local_spki_commit().expect("A spki"));

    let addr_b = back_b.local_udp_addr().expect("addr B");
    let ip_a = Ipv4Addr::new(192, 0, 2, 10);
    let ip_b = Ipv4Addr::new(192, 0, 2, 20);
    back_a
        .apply(&[PeerOp::Upsert {
            key: pk_b,
            psk: None,
            allowed_ips: vec![IpNet::new(IpAddr::V4(ip_b), 32).expect("v4")],
            keepalive_s: 0,
            initial_endpoint: Some(addr_b),
        }])
        .await
        .expect("apply A");
    back_b
        .apply(&[PeerOp::Upsert {
            key: pk_a,
            psk: None,
            allowed_ips: vec![IpNet::new(IpAddr::V4(ip_a), 32).expect("v4")],
            keepalive_s: 0,
            initial_endpoint: None,
        }])
        .await
        .expect("apply B");

    // Inject a 6-segment TCP/IPv4 GSO super-packet into A's VirtioNetV1 TUN fd.
    let mut seed = 0x7777_8888_u64;
    let payload = prng_bytes(&mut seed, 5 * 1200 + 300);
    let super_ip = build_tcp_v4_packet(&TcpV4Params {
        src: ip_a,
        dst: ip_b,
        src_port: 50_000,
        dst_port: 5201,
        ip_id: 10,
        df: true,
        seq: 100_000,
        ack: 1,
        flags: TCP_ACK | TCP_PSH,
        window: 65_000,
        ip_opts: &[],
        tcp_opts: &[],
        payload: &payload,
    });
    let super_frame = wrap_virtio(
        VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: 1200,
            csum_start: 20,
            csum_offset: 16,
        },
        &super_ip,
    );
    a_app.send(&super_frame).expect("inject GSO frame into A");

    // Read VirtioNetV1 frame(s) emerging from B's TUN fd, decode them, and verify full TCP payload.
    let mut received_tcp_data = Vec::new();
    let mut buf = vec![0_u8; 65_546];
    timeout(Duration::from_secs(5), async {
        while received_tcp_data.len() < payload.len() {
            match b_app.recv(&mut buf) {
                Ok(n) => {
                    let frame = &buf[..n];
                    decode_virtio_frame(frame, &mut |seg| {
                        assert!(ref_ipv4_hdr_valid(&seg), "received invalid IPv4 checksum");
                        assert!(ref_tcp_v4_valid(&seg), "received invalid TCP checksum");
                        received_tcp_data.extend_from_slice(&seg[40..]);
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                Err(err) => assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::WouldBlock,
                    "unexpected recv error on B TUN fd: {err}"
                ),
            }
        }
    })
    .await
    .expect("timed out receiving GSO/GRO stream on B");
    assert_eq!(received_tcp_data, payload);

    back_a.close().await;
    back_b.close().await;
}
