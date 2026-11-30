"""S2 (a): nesting (C6) through a kernel relay, three namespaces. Run through run.sh:  ./run.sh test_a.py [4|6]

Checks: end-to-end session through R carrying IPv4 and IPv6 both ways; B learns A's endpoint by roaming (B is
created with no endpoint for A); source address of the nested datagram; R blind (captures on R's wgm0 hold only
UDP 51821 between transport addresses, no marker in cleartext); 1280-byte app packets give 1360-byte nested
datagrams, unfragmented; advmss limits TCP both ways; outer sizes on the underlay.
"""
import json
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import sniff  # noqa: E402
from topo import Topo, tool, stop, tr, app4, app6, PORT, TP, UNDER  # noqa: E402

under = sys.argv[1] if len(sys.argv) > 1 else "4"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", f"a-underlay{under}")
os.makedirs(OUT, exist_ok=True)
MARK = "53322d504c41494e544558542d4d41524b4552"  # "S2-PLAINTEXT-MARKER"
res = {"underlay": "IPv" + under, "kernel": os.uname().release}


def log(k, v):
    res[k] = v
    print(f"{k}: {v}", flush=True)


t = Topo(underlay=under)
t.relay_filter()
A, R, B = t["A"], t["R"], t["B"]
log("A route to B's transport address", A.sh(f"ip -6 route get {tr('B')}").strip())
log("B endpoint for A before any traffic", t.endpoint("B", "A"))

caps = {
    "R-wgm0": tool(R, "sniff.py", "wgm0", f"{OUT}/R-wgm0.pcap"),
    "I-ir": tool(None, "sniff.py", "ir", f"{OUT}/I-ir.pcap"),
    "B-wgm0": tool(B, "sniff.py", "wgm0", f"{OUT}/B-wgm0.pcap"),
    "A-wgm0": tool(A, "sniff.py", "wgm0", f"{OUT}/A-wgm0.pcap"),
}
time.sleep(0.3)

pings = {}
for src, dst in (("A", "B"), ("B", "A")):
    for fam, addr, big in (("4", app4(dst), 1252), ("6", app6(dst), 1232)):
        h = t[src]
        r = h.sh(f"ping -{fam} -c 3 -i 0.2 -W 2 -p {MARK[:32]} {addr}", check=False)
        pings[f"{src}->{dst} IPv{fam} 56 B"] = r.strip().splitlines()[-2]
        r = h.sh(f"ping -{fam} -c 3 -i 0.2 -W 2 -M do -s {big} -p {MARK[:32]} {addr}", check=False)
        pings[f"{src}->{dst} IPv{fam} 1280-byte packet, DF"] = r.strip().splitlines()[-2]
        r = h.sh(f"ping -{fam} -c 1 -W 1 -M do -s {big + 1} {addr} 2>&1", check=False)
        pings[f"{src}->{dst} IPv{fam} 1281-byte packet, DF"] = " | ".join(r.strip().splitlines()[1:3])
log("pings", pings)
log("B endpoint for A after traffic (roamed)", t.endpoint("B", "A"))
log("A endpoint for B", t.endpoint("A", "B"))
rd = t.wg("R")
log("R's peers (public keys)", {("A" if k == t.pub["A"] else "B" if k == t.pub["B"] else "?"): v.get("endpoint")
                                for k, v in rd["peers"].items()})

# UDP marker datagrams both ways, IPv4 and IPv6
def send_marker(dst):
    s = socket.socket(socket.AF_INET6 if ":" in dst else socket.AF_INET, socket.SOCK_DGRAM)
    for _ in range(5):
        s.sendto(bytes.fromhex(MARK) * 20, (dst, 9999))
        time.sleep(0.01)


for src, dst in (("A", "B"), ("B", "A")):
    t[src].call(send_marker, app4(dst))
    t[src].call(send_marker, app6(dst))

# TCP bulk both ways, IPv4 then IPv6
tcp = {}
for fam, a in (("4", app4), ("6", app6)):
    srv = tool(B, "traffic.py", "tcpsink", a("B"), 5201, f"{OUT}/tcp{fam}-B.json")
    cli = tool(A, "traffic.py", "tcpbulk", a("B"), 5201, f"{OUT}/tcp{fam}-A.json")
    time.sleep(2)
    stop(cli, srv)
    ja = json.load(open(f"{OUT}/tcp{fam}-A.json"))
    tcp[f"IPv{fam}"] = {"A sent MB": round(sum(ja["tx"].values()) / 1e6, 1),
                        "A received MB": round(sum(ja["rx"].values()) / 1e6, 1)}
log("tcp bulk, 2 s each way at once", tcp)
time.sleep(0.3)
stop(*caps.values())

# ------------------------------------------------------------------ analysis
mark = bytes.fromhex(MARK)


def analyse_nested(path):
    """Everything on R's wgm0 (decrypted outer layer)."""
    kinds = {}
    nested_max = {}
    frag = 0
    marker = 0
    srcs = set()
    for ts, d, p, ln in sniff.read(path):
        if mark in p:
            marker += 1
        i = sniff.ip_info(p)
        if i is None:
            kinds["non-ip"] = kinds.get("non-ip", 0) + 1
            continue
        frag += i["frag"]
        ok = (i["v"] == 6 and i["proto"] == 17 and i["src"].startswith(TP.replace(":1001", ":1001"))
              and i["dst"].startswith(TP) and i.get("sport") == PORT and i.get("dport") == PORT)
        if ok:
            wgtype = p[i["l4"] + 8]
            k = f"udp {PORT} transport<->transport, WireGuard type {wgtype}"
            srcs.add(i["src"])
            key = f"{d} {i['src']}"
            nested_max[key] = max(nested_max.get(key, 0), i["len"])
        else:
            k = f"other v{i['v']} proto {i['proto']} {i['src']}->{i['dst']}"
        kinds[k] = kinds.get(k, 0) + 1
    return {"packets by kind": kinds, "largest nested datagram (IPv6 total length) per direction": nested_max,
            "fragments": frag, "packets containing the cleartext marker": marker, "nested sources": sorted(srcs)}


def analyse_outer(path):
    m = {}
    frag = 0
    df = {}
    for ts, d, p, ln in sniff.read(path):
        i = sniff.ip_info(p)
        if i is None or i["proto"] != 17:
            continue
        frag += i["frag"]
        k = f"{d} {i['src']}->{i['dst']}"
        m[k] = max(m.get(k, 0), i["len"])
        if i["v"] == 4:
            df[i["df"]] = df.get(i["df"], 0) + 1
    return {"largest outer UDP packet": m, "fragments": frag, "IPv4 DF bit set (count by value)": df}


def tcp_sizes(path, nested):
    """Largest TCP packets and SYN MSS options in the cleartext captures at A and B (inner packets)."""
    out = {}
    for ts, d, p, ln in sniff.read(path):
        i = sniff.ip_info(p)
        if i is None or i["proto"] != 6:
            continue
        o = i["l4"]
        flags = p[o + 13]
        k = f"{d} v{i['v']} {i['src']}"
        if flags & 0x02:
            doff = (p[o + 12] >> 4) * 4
            opts = p[o + 20:o + doff]
            j = 0
            while j < len(opts):
                if opts[j] == 0:
                    break
                if opts[j] == 1:
                    j += 1
                    continue
                if opts[j] == 2:
                    out.setdefault("SYN MSS", {})[k] = struct.unpack("!H", opts[j + 2:j + 4])[0]
                j += max(2, opts[j + 1])
    return out


def nested_tcp_sizes(path):
    """Nested datagram sizes on R during the TCP phase: inner packet = nested length - 80."""
    sizes = {}
    for ts, d, p, ln in sniff.read(path):
        i = sniff.ip_info(p)
        if i and i["v"] == 6 and i["proto"] == 17 and i.get("dport") == PORT and d == "in":
            sizes[i["len"]] = sizes.get(i["len"], 0) + 1
    top = sorted(sizes.items(), key=lambda kv: -kv[1])[:6]
    return {"most common nested lengths (in on R, count)": top, "max": max(sizes)}


log("R wgm0 (what the relay sees after its own decryption)", analyse_nested(f"{OUT}/R-wgm0.pcap"))
log("I<->R underlay", analyse_outer(f"{OUT}/I-ir.pcap"))
log("nested lengths at R", nested_tcp_sizes(f"{OUT}/R-wgm0.pcap"))
log("TCP MSS seen in cleartext at A", tcp_sizes(f"{OUT}/A-wgm0.pcap", False))
log("TCP MSS seen in cleartext at B", tcp_sizes(f"{OUT}/B-wgm0.pcap", False))
log("R forward chain", R.sh("nft list chain inet relay forward").strip())
log("R forwarding sysctls", R.sh("sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.wgm0.force_forwarding "
                                 "net.ipv6.conf.eth0.forwarding net.ipv4.ip_forward").strip())
json.dump(res, open(f"{OUT}/summary.json", "w"), indent=1, default=str)
t.close()
