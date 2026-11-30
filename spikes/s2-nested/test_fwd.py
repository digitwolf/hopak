"""S2 (a)/(c): per-interface forwarding on the relay beside a default-drop forward policy.  ./run.sh test_fwd.py

1. force_forwarding=1 on R's wgm0 only, all.forwarding=0, forward policy drop + the relay pair rule: relayed
   ping A->B works.
2. force_forwarding=0: nothing is forwarded (the forward hook is not even reached: counters stay put).
3. force_forwarding=1 but no pair rule: the default-drop policy drops it (the drop counter rises).
4. Policy accept and the pair rule: a datagram that enters R on eth0 for a transport address is not forwarded,
   because eth0's forwarding flag is 0 (per-interface, not global).
5. Writing net.ipv6.conf.all.forwarding (1 then 0) and net.ipv4.ip_forward: what happens to wgm0's flag.
"""
import json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from topo import Topo, tr, app4, app6, PORT, TP

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results", "fwd")
os.makedirs(OUT, exist_ok=True)
res = {}
def log(k, v):
    res[k] = v; print(f"{k}: {v}", flush=True)

t = Topo()
A, R, B = t["A"], t["R"], t["B"]

def counters():
    out = R.sh("nft list chain inet relay forward")
    return [l.strip() for l in out.splitlines() if "counter" in l]

def ping():
    r = A.sh(f"ping -c 5 -i 0.1 -W 1 {app4('B')}", check=False)
    return [l for l in r.splitlines() if "transmitted" in l][0]

t.relay_filter("drop", True)
R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=1")
log("1 ff=1, policy drop, pair rule: ping A->B", ping()); log("1 counters", counters())

R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=0")
t.relay_filter("drop", True)
log("2 ff=0: ping A->B", ping()); log("2 counters", counters())
log("2 R Ip6 stats", R.sh("nstat -az Ip6InAddrErrors Ip6InNoRoutes Ip6OutForwDatagrams Ip6InDiscards").strip())

R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=1")
t.relay_filter("drop", False)
log("3 ff=1, policy drop, no pair rule: ping A->B", ping()); log("3 counters", counters())

# 4: from the 'internet' namespace into R's eth0 towards B's transport address
R.sh(f"""nft -f - <<'EOF2'
table inet relay {{}}
delete table inet relay
table inet relay {{
  chain forward {{ type filter hook forward priority filter - 10; policy accept;
    iifname eth0 counter comment "from eth0"
    iifname wgm0 oifname wgm0 ip6 saddr {TP}::/64 ip6 daddr {TP}::/64 udp dport {PORT} counter accept
  }}
}}
EOF2""")
import subprocess
subprocess.run(f"ip -6 route add {TP}::/64 via 2001:db8:1::2", shell=True, check=True)
before = R.sh("nstat -az Ip6InAddrErrors Ip6InNoRoutes Ip6OutForwDatagrams").strip()
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
for _ in range(10):
    s.sendto(b"from-the-internet", (tr("B"), PORT)); time.sleep(0.01)
time.sleep(0.2)
log("4 policy accept, 10 datagrams from I via R's eth0 to B's transport address: counters", counters())
log("4 R Ip6 stats before", before)
log("4 R Ip6 stats after", R.sh("nstat -az Ip6InAddrErrors Ip6InNoRoutes Ip6OutForwDatagrams").strip())
log("4 ping A->B with the same chain (wgm0->wgm0 still forwarded)", ping())

# 5: global flags reset behind the agent
def flags():
    return R.sh("sysctl net.ipv6.conf.all.forwarding net.ipv6.conf.wgm0.forwarding net.ipv6.conf.wgm0.force_forwarding net.ipv6.conf.eth0.forwarding").strip().replace("\n", "; ")
log("5 start", flags())
R.sh("sysctl -qw net.ipv6.conf.all.forwarding=1"); log("5 after all.forwarding=1", flags())
R.sh("sysctl -qw net.ipv6.conf.all.forwarding=0"); log("5 after all.forwarding=0", flags())
log("5 ping A->B now", ping())
R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=1")
R.sh("sysctl -qw net.ipv6.conf.all.forwarding=0"); log("5 ff=1 again, then all.forwarding=0 written while already 0", flags())
R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=1"); log("5 ff=1 again", flags())
R.sh("sysctl -qw net.ipv4.ip_forward=1; sysctl -qw net.ipv4.ip_forward=0"); log("5 after ip_forward 1 then 0", flags())
log("5 ping A->B now", ping())
R.sh("sysctl -qw net.ipv6.conf.wgm0.forwarding=0"); log("5 after wgm0.forwarding=0 written", flags())
R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=1; sysctl -qw net.ipv6.conf.default.forwarding=0"); log("5 after ff=1, default.forwarding=0 written", flags())
json.dump(res, open(f"{OUT}/summary.json", "w"), indent=1)
t.close()
