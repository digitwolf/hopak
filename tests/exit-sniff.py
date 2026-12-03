#!/usr/bin/env python3
"""Print the MSS option of the TCP SYN and SYN-ACK segments seen on one interface, for tests/exit-netns.sh.

Usage: exit-sniff.py IFACE PORT [--count N] [--timeout SECONDS]

It opens an AF_PACKET socket bound to IFACE (root in the namespace it runs in) and reads every frame, in and
out. Ethernet devices (a veth) carry a 14-byte header; devices without one (WireGuard, ARPHRD_NONE) carry
the IP header first. IPv4 and IPv6 are parsed; IPv6 extension headers are not, so a segment behind one is
skipped. For each SYN or SYN-ACK whose source or destination port is PORT it prints one line:

    in syn-ack 203.0.113.80:8005 > 100.80.7.20:40312 mss 1240

The direction is `in` or `out` as the kernel saw it on IFACE, and the MSS is read from the option bytes of
the segment itself (`mss none` without the option), never from a socket option. Once the socket is bound it
prints `listening on IFACE` to standard error, so the caller can wait for it before it opens the connection.
It exits after N matching segments (default 2) with status 0, or at the timeout (default 5 s) with status 0
if it printed any line and 1 if it printed none. Standard library only.
"""

import argparse
import ipaddress
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
ARPHRD_ETHER = 1
ARPHRD_LOOPBACK = 772
ARPHRD_NONE = 0xFFFE
PACKET_OUTGOING = 4
ETH_HEADER = 14
ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_IPV6 = 0x86DD
TCP = 6
SYN = 0x02
ACK = 0x10


def ip_packet(frame, hatype):
    """The IP packet in a frame, or None: after the Ethernet header, or at offset 0 for a bare-IP device."""
    if hatype in (ARPHRD_ETHER, ARPHRD_LOOPBACK):
        if len(frame) < ETH_HEADER:
            return None
        (ethertype,) = struct.unpack("!H", frame[12:14])
        if ethertype not in (ETHERTYPE_IPV4, ETHERTYPE_IPV6):
            return None
        return frame[ETH_HEADER:]
    # ARPHRD_NONE and other devices without a link-layer header: the version nibble says what follows.
    return frame


def tcp_segment(packet):
    """(source, destination, TCP header bytes) of an IPv4 or IPv6 packet that carries TCP, or None."""
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4:
        if len(packet) < 20:
            return None
        ihl = (packet[0] & 0x0F) * 4
        if packet[9] != TCP or len(packet) < ihl + 20:
            return None
        (fragment,) = struct.unpack("!H", packet[6:8])
        if fragment & 0x1FFF:
            return None
        src = ipaddress.IPv4Address(packet[12:16])
        dst = ipaddress.IPv4Address(packet[16:20])
        return src, dst, packet[ihl:]
    if version == 6:
        if len(packet) < 60 or packet[6] != TCP:
            return None
        src = ipaddress.IPv6Address(packet[8:24])
        dst = ipaddress.IPv6Address(packet[24:40])
        return src, dst, packet[40:]
    return None


def mss_option(tcp):
    """The MSS from the TCP options, None without the option, or 'bad' for options that do not parse."""
    offset = (tcp[12] >> 4) * 4
    if offset < 20 or len(tcp) < offset:
        return "bad"
    options = tcp[20:offset]
    i = 0
    while i < len(options):
        kind = options[i]
        if kind == 0:
            return None
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(options):
            return "bad"
        length = options[i + 1]
        if length < 2 or i + length > len(options):
            return "bad"
        if kind == 2:
            if length != 4:
                return "bad"
            return struct.unpack("!H", options[i + 2 : i + 4])[0]
        i += length
    return None


def endpoint(address, port):
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def main():
    parser = argparse.ArgumentParser(description="Print the MSS of SYN and SYN-ACK segments on one interface.")
    parser.add_argument("iface")
    parser.add_argument("port", type=int)
    parser.add_argument("--count", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((args.iface, 0))
    print(f"listening on {args.iface}", file=sys.stderr, flush=True)
    deadline = time.monotonic() + args.timeout
    printed = 0
    while printed < args.count:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        sock.settimeout(left)
        try:
            frame, address = sock.recvfrom(65535)
        except socket.timeout:
            break
        # address: (ifname, protocol, pkttype, hatype, hwaddr)
        packet = ip_packet(frame, address[3])
        segment = tcp_segment(packet) if packet is not None else None
        if segment is None:
            continue
        src, dst, tcp = segment
        if len(tcp) < 20:
            continue
        sport, dport = struct.unpack("!HH", tcp[0:4])
        flags = tcp[13]
        if not flags & SYN or args.port not in (sport, dport):
            continue
        kind = "syn-ack" if flags & ACK else "syn"
        direction = "out" if address[2] == PACKET_OUTGOING else "in"
        mss = mss_option(tcp)
        shown = "none" if mss is None else mss
        print(f"{direction} {kind} {endpoint(src, sport)} > {endpoint(dst, dport)} mss {shown}", flush=True)
        printed += 1
    return 0 if printed else 1


if __name__ == "__main__":
    sys.exit(main())
