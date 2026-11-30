"""Minimal netlink helpers for spike S2: WireGuard over generic netlink, nf_tables set elements.

No dependencies beyond the standard library. Runs inside an unprivileged user+network namespace.
"""
import os
import socket
import struct
import ipaddress

NLM_F_REQUEST = 0x1
NLM_F_MULTI = 0x2
NLM_F_ACK = 0x4
NLM_F_ROOT = 0x100
NLM_F_MATCH = 0x200
NLM_F_DUMP = NLM_F_ROOT | NLM_F_MATCH
NLM_F_CREATE = 0x400
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLA_F_NESTED = 0x8000
NETLINK_GENERIC = 16
NETLINK_NETFILTER = 12
GENL_ID_CTRL = 0x10
CTRL_CMD_GETFAMILY = 3
CTRL_ATTR_FAMILY_ID = 1
CTRL_ATTR_FAMILY_NAME = 2


def nla(t, payload):
    hdr = struct.pack("=HH", 4 + len(payload), t)
    pad = (-len(payload)) % 4
    return hdr + payload + b"\0" * pad


def nla_nested(t, *children):
    return nla(t | NLA_F_NESTED, b"".join(children))


def parse_attrs(data):
    out = {}
    i = 0
    while i + 4 <= len(data):
        ln, t = struct.unpack_from("=HH", data, i)
        if ln < 4:
            break
        out.setdefault(t & 0x3FFF, []).append(data[i + 4:i + ln])
        i += (ln + 3) & ~3
    return out


def attrs_list(data):
    i = 0
    res = []
    while i + 4 <= len(data):
        ln, t = struct.unpack_from("=HH", data, i)
        if ln < 4:
            break
        res.append((t & 0x3FFF, data[i + 4:i + ln]))
        i += (ln + 3) & ~3
    return res


class Netlink:
    def __init__(self, proto):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, proto)
        self.sock.bind((0, 0))
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        self.seq = 1

    def send(self, mtype, flags, payload):
        self.seq += 1
        msg = struct.pack("=IHHII", 16 + len(payload), mtype, flags, self.seq, 0) + payload
        self.sock.send(msg)
        return self.seq

    def recv_all(self, seq):
        """Returns list of (type, payload) until DONE or ACK/error for seq."""
        res = []
        while True:
            data = self.sock.recv(1 << 20)
            i = 0
            done = False
            while i + 16 <= len(data):
                ln, t, fl, s, pid = struct.unpack_from("=IHHII", data, i)
                body = data[i + 16:i + ln]
                i += (ln + 3) & ~3
                if s != seq:
                    continue
                if t == NLMSG_ERROR:
                    err = struct.unpack_from("=i", body)[0]
                    if err != 0:
                        raise OSError(-err, os.strerror(-err))
                    done = True
                elif t == NLMSG_DONE:
                    done = True
                else:
                    res.append((t, body))
                    if not fl & NLM_F_MULTI:
                        done = True
            if done:
                return res


# ---------------------------------------------------------------- WireGuard
WG_CMD_GET_DEVICE = 0
WG_CMD_SET_DEVICE = 1
WGDEVICE_A_IFINDEX, WGDEVICE_A_IFNAME, WGDEVICE_A_PRIVATE_KEY, WGDEVICE_A_PUBLIC_KEY = 1, 2, 3, 4
WGDEVICE_A_FLAGS, WGDEVICE_A_LISTEN_PORT, WGDEVICE_A_FWMARK, WGDEVICE_A_PEERS = 5, 6, 7, 8
WGPEER_A_PUBLIC_KEY, WGPEER_A_PRESHARED_KEY, WGPEER_A_FLAGS, WGPEER_A_ENDPOINT = 1, 2, 3, 4
WGPEER_A_KEEPALIVE, WGPEER_A_LAST_HANDSHAKE, WGPEER_A_RX, WGPEER_A_TX, WGPEER_A_ALLOWEDIPS = 5, 6, 7, 8, 9
WGPEER_F_REPLACE_ALLOWEDIPS = 2
WGPEER_F_UPDATE_ONLY = 4
WGALLOWEDIP_A_FAMILY, WGALLOWEDIP_A_IPADDR, WGALLOWEDIP_A_CIDR_MASK = 1, 2, 3


def sockaddr(ep):
    """ep: (ip_str, port)."""
    ip, port = ep
    a = ipaddress.ip_address(ip)
    if a.version == 4:
        return struct.pack("=H", socket.AF_INET) + struct.pack("!H", port) + a.packed + b"\0" * 8
    return struct.pack("=H", socket.AF_INET6) + struct.pack("!HI", port, 0) + a.packed + struct.pack("=I", 0)


def parse_sockaddr(b):
    fam = struct.unpack_from("=H", b)[0]
    port = struct.unpack_from("!H", b, 2)[0]
    if fam == socket.AF_INET:
        return (str(ipaddress.IPv4Address(b[4:8])), port)
    if fam == socket.AF_INET6:
        return (str(ipaddress.IPv6Address(b[8:24])), port)
    return None


class WG:
    def __init__(self, ifname="wgm0"):
        self.nl = Netlink(NETLINK_GENERIC)
        self.ifname = ifname
        self.fam = self._family("wireguard")

    def _family(self, name):
        p = struct.pack("=BBH", CTRL_CMD_GETFAMILY, 1, 0) + nla(CTRL_ATTR_FAMILY_NAME, name.encode() + b"\0")
        seq = self.nl.send(GENL_ID_CTRL, NLM_F_REQUEST, p)
        (t, body), = self.nl.recv_all(seq)
        a = parse_attrs(body[4:])
        return struct.unpack("=H", a[CTRL_ATTR_FAMILY_ID][0][:2])[0]

    def _ifn(self):
        return nla(WGDEVICE_A_IFNAME, self.ifname.encode() + b"\0")

    def set_device(self, private_key=None, port=None, peers=()):
        p = struct.pack("=BBH", WG_CMD_SET_DEVICE, 1, 0) + self._ifn()
        if private_key is not None:
            p += nla(WGDEVICE_A_PRIVATE_KEY, private_key)
        if port is not None:
            p += nla(WGDEVICE_A_LISTEN_PORT, struct.pack("=H", port))
        if peers:
            p += nla_nested(WGDEVICE_A_PEERS, *[nla_nested(0, pe) for pe in peers])
        seq = self.nl.send(self.fam, NLM_F_REQUEST | NLM_F_ACK, p)
        self.nl.recv_all(seq)

    @staticmethod
    def peer(pub, endpoint=None, allowed=(), keepalive=None, replace_allowed=False, update_only=False):
        b = nla(WGPEER_A_PUBLIC_KEY, pub)
        fl = (WGPEER_F_REPLACE_ALLOWEDIPS if replace_allowed else 0) | (WGPEER_F_UPDATE_ONLY if update_only else 0)
        if fl:
            b += nla(WGPEER_A_FLAGS, struct.pack("=I", fl))
        if endpoint is not None:
            b += nla(WGPEER_A_ENDPOINT, sockaddr(endpoint))
        if keepalive is not None:
            b += nla(WGPEER_A_KEEPALIVE, struct.pack("=H", keepalive))
        if allowed:
            items = []
            for net in allowed:
                n = ipaddress.ip_network(net)
                fam = socket.AF_INET if n.version == 4 else socket.AF_INET6
                items.append(nla_nested(0, nla(WGALLOWEDIP_A_FAMILY, struct.pack("=H", fam)),
                                        nla(WGALLOWEDIP_A_IPADDR, n.network_address.packed),
                                        nla(WGALLOWEDIP_A_CIDR_MASK, struct.pack("=B", n.prefixlen))))
            b += nla_nested(WGPEER_A_ALLOWEDIPS, *items)
        return b

    def set_endpoint(self, pub, endpoint):
        self.set_device(peers=[self.peer(pub, endpoint=endpoint, update_only=True)])

    def dump(self):
        p = struct.pack("=BBH", WG_CMD_GET_DEVICE, 1, 0) + self._ifn()
        seq = self.nl.send(self.fam, NLM_F_REQUEST | NLM_F_DUMP, p)
        dev = {"peers": {}}
        for t, body in self.nl.recv_all(seq):
            a = parse_attrs(body[4:])
            if WGDEVICE_A_PUBLIC_KEY in a:
                dev["public_key"] = a[WGDEVICE_A_PUBLIC_KEY][0]
            if WGDEVICE_A_LISTEN_PORT in a:
                dev["port"] = struct.unpack("=H", a[WGDEVICE_A_LISTEN_PORT][0][:2])[0]
            for peers in a.get(WGDEVICE_A_PEERS, []):
                for _, pe in attrs_list(peers):
                    pa = parse_attrs(pe)
                    key = pa[WGPEER_A_PUBLIC_KEY][0]
                    d = dev["peers"].setdefault(key, {"allowed": []})
                    if WGPEER_A_ENDPOINT in pa:
                        d["endpoint"] = parse_sockaddr(pa[WGPEER_A_ENDPOINT][0])
                    if WGPEER_A_RX in pa:
                        d["rx"] = struct.unpack("=Q", pa[WGPEER_A_RX][0])[0]
                        d["tx"] = struct.unpack("=Q", pa[WGPEER_A_TX][0])[0]
                    if WGPEER_A_LAST_HANDSHAKE in pa:
                        s, ns = struct.unpack("=qq", pa[WGPEER_A_LAST_HANDSHAKE][0])
                        d["handshake"] = s + ns / 1e9
                    for _, ai in attrs_list(pa.get(WGPEER_A_ALLOWEDIPS, [b""])[0]):
                        aa = parse_attrs(ai)
                        ip = ipaddress.ip_address(aa[WGALLOWEDIP_A_IPADDR][0])
                        d["allowed"].append(f"{ip}/{aa[WGALLOWEDIP_A_CIDR_MASK][0][0]}")
        return dev


# ---------------------------------------------------------------- nf_tables set elements
NFNL_SUBSYS_NFTABLES = 10
NFNL_MSG_BATCH_BEGIN = 0x10
NFNL_MSG_BATCH_END = 0x11
NFT_MSG_NEWSETELEM = 12
NFT_MSG_DELSETELEM = 14
NFT_MSG_DESTROYSETELEM = 30
NFTA_SET_ELEM_LIST_TABLE, NFTA_SET_ELEM_LIST_SET, NFTA_SET_ELEM_LIST_ELEMENTS = 1, 2, 3
NFTA_SET_ELEM_KEY, NFTA_SET_ELEM_TIMEOUT = 1, 4
NFTA_DATA_VALUE = 1
NFTA_LIST_ELEM = 1


class NftSet:
    """Writes elements of one set over nf_tables netlink, one batch (one transaction) per call."""

    def __init__(self, family, table, setname):
        self.nl = Netlink(NETLINK_NETFILTER)
        self.family = family  # NFPROTO_INET = 1
        self.table = table
        self.set = setname

    def _msg(self, mtype, flags, seq, payload, res_id=0):
        nfg = struct.pack("=BBH", self.family, 0, socket.htons(res_id))
        body = nfg + payload
        return struct.pack("=IHHII", 16 + len(body), mtype, flags, seq, 0) + body

    def _elems(self, addrs, timeout_ms):
        items = []
        for a in addrs:
            e = nla_nested(NFTA_SET_ELEM_KEY, nla(NFTA_DATA_VALUE, ipaddress.ip_address(a).packed))
            if timeout_ms is not None:
                e += nla(NFTA_SET_ELEM_TIMEOUT, struct.pack("!Q", timeout_ms))
            items.append(nla_nested(NFTA_LIST_ELEM, e))
        return (nla(NFTA_SET_ELEM_LIST_TABLE, self.table.encode() + b"\0") +
                nla(NFTA_SET_ELEM_LIST_SET, self.set.encode() + b"\0") +
                nla_nested(NFTA_SET_ELEM_LIST_ELEMENTS, *items))

    def batch(self, ops):
        """ops: list of (kind, addrs, timeout_ms) with kind in add|destroy|del. Returns after the ACK."""
        nl = self.nl
        nl.seq += 1
        begin_seq = nl.seq
        msgs = [struct.pack("=IHHII", 20, NFNL_MSG_BATCH_BEGIN, NLM_F_REQUEST, begin_seq, 0) +
                struct.pack("=BBH", 0, 0, socket.htons(NFNL_SUBSYS_NFTABLES))]
        seqs = []
        for kind, addrs, tmo in ops:
            nl.seq += 1
            seqs.append(nl.seq)
            mt = {"add": NFT_MSG_NEWSETELEM, "destroy": NFT_MSG_DESTROYSETELEM, "del": NFT_MSG_DELSETELEM}[kind]
            fl = NLM_F_REQUEST | NLM_F_ACK | (NLM_F_CREATE if kind == "add" else 0)
            msgs.append(self._msg((NFNL_SUBSYS_NFTABLES << 8) | mt, fl, nl.seq,
                                  self._elems(addrs, tmo if kind == "add" else None)))
        nl.seq += 1
        msgs.append(struct.pack("=IHHII", 20, NFNL_MSG_BATCH_END, NLM_F_REQUEST, nl.seq, 0) +
                    struct.pack("=BBH", 0, 0, socket.htons(NFNL_SUBSYS_NFTABLES)))
        nl.sock.send(b"".join(msgs))
        pending = set(seqs)
        while pending:
            data = nl.sock.recv(65536)
            i = 0
            while i + 16 <= len(data):
                ln, t, fl, s, pid = struct.unpack_from("=IHHII", data, i)
                body = data[i + 16:i + ln]
                i += (ln + 3) & ~3
                if t == NLMSG_ERROR:
                    err = struct.unpack_from("=i", body)[0]
                    pending.discard(s)
                    if err != 0:
                        raise OSError(-err, os.strerror(-err))

    def pin(self, addrs, timeout_ms=2000):
        # destroy (no error when absent) then add: a fresh timeout, one transaction
        self.batch([("destroy", addrs, None), ("add", addrs, timeout_ms)])

    def unpin(self, addrs):
        self.batch([("destroy", addrs, None)])
