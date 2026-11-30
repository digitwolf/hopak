"""A tcpdump stand-in: AF_PACKET capture on one interface into a pcap file (LINUX_SLL), and a reader.

usage (inside a namespace): python3 sniff.py IFACE OUT.pcap   -- captures until SIGTERM/SIGINT
"""
import signal
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003
SO_TIMESTAMPNS = 35
LINKTYPE_LINUX_SLL = 113
PKTTYPE = {0: "in", 1: "bcast", 2: "mcast", 3: "otherhost", 4: "out"}


def capture(iface, out, snap=2048):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 25)
    s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)  # kernel receive timestamps
    s.bind((iface, 0))
    s.settimeout(0.2)
    stop = []
    signal.signal(signal.SIGTERM, lambda *a: stop.append(1))
    signal.signal(signal.SIGINT, lambda *a: stop.append(1))
    with open(out, "wb") as f:
        f.write(struct.pack("=IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snap, LINKTYPE_LINUX_SLL))
        print("ready", flush=True)
        draining = False
        while True:
            if stop and not draining:
                draining = True
                s.setblocking(False)  # empty the socket buffer before exiting
            try:
                data, anc, _, addr = s.recvmsg(65536, 64)
            except BlockingIOError:
                break
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            t = time.time()
            for lvl, typ, val in anc:
                if lvl == socket.SOL_SOCKET and typ == SO_TIMESTAMPNS:
                    sec, nsec = struct.unpack("=qq", val[:16])
                    t = sec + nsec / 1e9
            proto, pkttype, hatype = addr[1], addr[2], addr[3]
            sll = struct.pack("!HHH8sH", pkttype, hatype, 0, b"", proto)
            cap = sll + data[:snap]
            f.write(struct.pack("=IIII", int(t), int((t % 1) * 1e6), len(cap), len(sll) + len(data)))
            f.write(cap)


def read(path):
    """Yields (time, direction, l3 bytes, original l3 length)."""
    with open(path, "rb") as f:
        f.read(24)
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, usec, incl, orig = struct.unpack("=IIII", h)
            cap = f.read(incl)
            pkttype = struct.unpack("!H", cap[:2])[0]
            yield sec + usec / 1e6, PKTTYPE.get(pkttype, str(pkttype)), cap[16:], orig - 16


def ip_info(p):
    """Basic L3/L4 decode: dict with v, src, dst, proto, len, frag, sport, dport, l4 payload offset."""
    import ipaddress
    if not p:
        return None
    v = p[0] >> 4
    d = {"v": v}
    if v == 4:
        ihl = (p[0] & 15) * 4
        d.update(len=struct.unpack("!H", p[2:4])[0], proto=p[9], src=str(ipaddress.IPv4Address(p[12:16])),
                 dst=str(ipaddress.IPv4Address(p[16:20])), df=bool(p[6] & 0x40),
                 frag=bool(p[6] & 0x20) or (struct.unpack("!H", p[6:8])[0] & 0x1FFF) != 0)
        off = ihl
    elif v == 6:
        d.update(len=40 + struct.unpack("!H", p[4:6])[0], proto=p[6], src=str(ipaddress.IPv6Address(p[8:24])),
                 dst=str(ipaddress.IPv6Address(p[24:40])), frag=p[6] == 44)
        off = 40
    else:
        return None
    if d["proto"] in (6, 17) and len(p) >= off + 4:
        d["sport"], d["dport"] = struct.unpack("!HH", p[off:off + 4])
        d["l4"] = off
    return d


if __name__ == "__main__":
    capture(sys.argv[1], sys.argv[2])
