"""S2 (c): pin elements over nf_tables netlink, the reply-direction rule beside the pin, the output skuid rule.
./run.sh test_c.py

1. Pin latency. A streams 10,000 datagrams/s to B through the relay; each arrives on B's wgm0 as a nested
   datagram from A's transport address. B pins A's transport address (2 s timeout) by one of three methods:
   a raw nf_tables netlink batch (lib/nl.py), libnftables in-process (ctypes), and a spawned `nft`. A kernel-
   timestamped capture on B's wgm0 gives every arrival; the pin rule's counter gives how many were dropped;
   the first dropped arrival is therefore arrival[N - dropped], and its time minus the time the request was
   issued is the pin's effective latency (resolution 0.1 ms, the packet spacing). A counter rule in front of
   the pin counts all arrivals, which checks that the capture missed none. 20 trials per method.
2. The rule order: with `ct state established ct direction reply accept` before the pin rule, a pinned peer's
   nested datagrams pass whenever they are conntrack replies (the flow was opened by the pinning side).
3. The output rule `oifname wgm0 udp dport 8766 meta skuid != 0 drop` (and tcp 8765/8767) for a root and a
   non-root sender inside the namespace.
"""
import ctypes
import json
import os
import random
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import nl  # noqa: E402
import sniff  # noqa: E402
from topo import Topo, tool, stop, tr, app4, app6, PORT, TP  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results", "c")
os.makedirs(OUT, exist_ok=True)
res = {"kernel": os.uname().release}
TRIALS = int(os.environ.get("TRIALS", "20"))


def log(k, v):
    res[k] = v
    print(f"{k}: {v}", flush=True)


t = Topo()
t.relay_filter()
A, R, B = t["A"], t["R"], t["B"]
A.sh(f"ping -6 -c 2 -i 0.2 {app6('B')}")  # A opens the session and the nested flow


def b_table(ct_first=False):
    pin = f"iifname wgm0 udp dport {PORT} ip6 saddr @pinned counter drop comment \"pin\""
    ct = "iifname wgm0 ct state established ct direction reply counter accept comment \"ct-reply\""
    rules = (ct, pin) if ct_first else (pin, ct)
    return f"""nft -f - <<'EOF'
table inet wgmesh {{}}
delete table inet wgmesh
table inet wgmesh {{
  set pinned {{ type ipv6_addr; flags timeout; }}
  chain input {{ type filter hook input priority filter - 10; policy accept;
    iifname wgm0 ip6 saddr {tr('A')} udp dport {PORT} counter comment "arrivals"
    {rules[0]}
    {rules[1]}
  }}
}}
EOF"""


def counters(ns):
    out = {}
    for line in ns.sh("nft list table inet wgmesh").splitlines():
        if "comment" in line and "counter packets" in line:
            n = int(line.split("counter packets")[1].split()[0])
            out[line.split('comment "')[1].split('"')[0]] = n
    return out


# ---------------------------------------------------------------- 1. pin latency
def pin_by(method, addr):
    """Runs in B's namespace. Returns (t_issue, t_return)."""
    if method == "netlink":
        s = nl.NftSet(1, "wgmesh", "pinned")
        t0 = time.time()
        s.batch([("add", [addr], 2000)])
        return t0, time.time()
    if method == "libnftables":
        lib = ctypes.CDLL("libnftables.so.1")
        lib.nft_ctx_new.restype = ctypes.c_void_p
        lib.nft_run_cmd_from_buffer.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        ctx = lib.nft_ctx_new(0)
        cmd = f"add element inet wgmesh pinned {{ {addr} timeout 2s }}".encode()
        t0 = time.time()
        rc = lib.nft_run_cmd_from_buffer(ctx, cmd)
        t1 = time.time()
        if rc != 0:
            raise RuntimeError("libnftables failed")
        return t0, t1
    t0 = time.time()
    subprocess.run(["nft", "add", "element", "inet", "wgmesh", "pinned", f"{{ {addr} timeout 2s }}"], check=True)
    return t0, time.time()


B.sh(b_table())
sink = tool(B, "traffic.py", "udpsink", app6("B"), 9000, f"{OUT}/sink.json")
lat = {}
for method in ("netlink", "libnftables", "nft-cli"):
    lat[method] = []
    for trial in range(TRIALS):
        B.sh("nft flush set inet wgmesh pinned")
        c0 = counters(B)
        cap = tool(B, "sniff.py", "wgm0", f"{OUT}/pin.pcap")
        snd = tool(A, "traffic.py", "udpsend", app6("B"), 9000, 10000, 64, f"{OUT}/send.json")
        time.sleep(0.15 + random.random() * 0.05)
        t0, t1 = B.call(pin_by, method, tr("A"))
        time.sleep(0.15)
        stop(snd)
        time.sleep(0.1)
        stop(cap)
        c = {k: v - c0.get(k, 0) for k, v in counters(B).items()}
        arr = sorted(ts for ts, d, p, ln in sniff.read(f"{OUT}/pin.pcap")
                     if d == "in" and (i := sniff.ip_info(p)) and i["src"] == tr("A") and i.get("dport") == PORT)
        dropped = c["pin"]
        first = arr[len(arr) - dropped] if 0 < dropped <= len(arr) else None
        last_passed = arr[len(arr) - dropped - 1] if dropped < len(arr) else None
        lat[method].append({
            "call_ms": round((t1 - t0) * 1e3, 3),
            "effective_ms": round((first - t0) * 1e3, 3) if first else None,
            "last_accepted_before_ms": round((last_passed - t0) * 1e3, 3) if last_passed else None,
            "arrivals_counter": c["arrivals"], "arrivals_captured": len(arr), "dropped": dropped,
        })
    eff = [x["effective_ms"] for x in lat[method] if x["effective_ms"] is not None]
    calls = [x["call_ms"] for x in lat[method]]
    complete = sum(1 for x in lat[method] if x["arrivals_counter"] == x["arrivals_captured"])
    log(f"1 pin via {method}", {
        "trials": len(lat[method]), "capture complete in": complete,
        "call ms (min/median/max)": (min(calls), sorted(calls)[len(calls) // 2], max(calls)),
        "effective ms after issue (min/median/max)": (min(eff), sorted(eff)[len(eff) // 2], max(eff)) if eff else None,
        "effective ms after return (max)": max(x["effective_ms"] - x["call_ms"] for x in lat[method]
                                                 if x["effective_ms"] is not None) if eff else None,
    })
stop(sink)
json.dump(lat, open(f"{OUT}/pin-latency.json", "w"), indent=1)


# ---------------------------------------------------------------- 2. rule order and conntrack direction
def flow_case(opener, ct_first):
    """Fresh nested flow opened by `opener`; then B pins A and A streams to B through the relay."""
    tt = Topo()
    tt.relay_filter()
    a, b = tt["A"], tt["B"]
    b.sh(b_table(ct_first))
    if opener == "B":
        tt.setep("B", "A", tt.handle("A"))
        b.sh(f"ping -6 -c 2 -i 0.2 {app6('A')}")
    else:
        a.sh(f"ping -6 -c 2 -i 0.2 {app6('B')}")
    ct = b.sh(f"conntrack -L -f ipv6 -p udp --dport {PORT} 2>/dev/null || cat /proc/net/nf_conntrack 2>/dev/null",
              check=False).strip()
    c0 = counters(b)
    b.call(pin_by, "netlink", tr("A"))
    tt.setep("B", "A", tt.real("A"))  # what an upgrade writes while the pin holds
    snd = tool(a, "traffic.py", "udpsend", app6("B"), 9000, 200, 64, f"{OUT}/send2.json")
    time.sleep(0.5)
    stop(snd)
    out = {"conntrack at B": ct.splitlines()[:2], "counters at B while pinned": {k: v - c0.get(k, 0) for k, v in counters(b).items()},
           "B endpoint for A after 0.5 s pinned": tt.endpoint("B", "A")}
    tt.close()
    return out


t.close()
for opener in ("A", "B"):
    for ct_first in (False, True):
        log(f"2 nested flow opened by {opener}, {'ct-reply rule before pin' if ct_first else 'pin rule first'}",
            flow_case(opener, ct_first))

# ---------------------------------------------------------------- 3. output skuid rule
t = Topo()
t.relay_filter()
A, R, B = t["A"], t["R"], t["B"]
A.sh(f"ping -6 -c 2 -i 0.2 {app6('B')}")
A.sh(f"""nft -f - <<'EOF'
table inet wgmesh-out {{
  chain output {{ type filter hook output priority filter - 10; policy accept;
    oifname wgm0 udp dport 8766 meta skuid != 0 counter drop comment "udp8766"
    oifname wgm0 udp sport 8766 meta skuid != 0 counter drop comment "udp-from-8766"
    oifname wgm0 tcp dport {{ 8765, 8767 }} meta skuid != 0 counter drop comment "tcp"
  }}
}}
EOF""")
usink = tool(B, "traffic.py", "udpsink", app6("B"), 8766, f"{OUT}/sink8766.json")
tsink = B.popen([sys.executable, "-c", f"""
import socket,time
s=socket.socket(socket.AF_INET6); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('{app6('B')}', 8767)); s.listen(8); s.settimeout(4)
n=0
try:
    while True: c,_=s.accept(); n+=1
except Exception: pass
print('accepted', n)
"""], stdout=subprocess.PIPE, text=True)
time.sleep(0.3)
probe = f"""
import socket,struct,os,time
r={{'uid': os.getuid()}}
s=socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
try:
    s.sendto(struct.pack('!Id', os.getuid() + 1000, time.time()), ('{app6('B')}', 8766)); r['udp 8766']='sent'
except OSError as e: r['udp 8766']=repr(e)
c=socket.socket(socket.AF_INET6); c.settimeout(1)
try:
    c.connect(('{app6('B')}', 8767)); r['tcp 8767']='connected'
except OSError as e: r['tcp 8767']=repr(e)
print(r)
"""
skuid = {}
skuid["root (uid 0 in the namespace)"] = subprocess.run(
    ["nsenter", "-t", str(A.pid), "-n", sys.executable, "-c", probe], capture_output=True, text=True).stdout.strip()
r = subprocess.run(["nsenter", "-t", str(A.pid), "-n", "setpriv", "--reuid=1000", "--regid=1000", "--clear-groups",
                    sys.executable, "-c", probe], capture_output=True, text=True)
skuid["uid 1000 in the namespace"] = (r.stdout + r.stderr).strip()
time.sleep(0.3)
stop(usink)
skuid["datagrams B received on 8766 (seq = uid + 1000)"] = [x[0] for x in json.load(open(f"{OUT}/sink8766.json"))["rx"]]
skuid["B tcp listener"] = tsink.communicate()[0].strip()
skuid["A output counters"] = [l.strip() for l in A.sh("nft list table inet wgmesh-out").splitlines() if "counter" in l]
log("3 output skuid rule", skuid)

json.dump(res, open(f"{OUT}/summary.json", "w"), indent=1, default=str)
t.close()
