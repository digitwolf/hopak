"""S2 (b) NAT variant, diagnostic: Linux masquerade and a simultaneous open.  ./run.sh test_natclash.py

A is behind NA (nftables masquerade). A's session with R gives A the reflexive address 192.0.2.2:51821. If B's
first direct datagram to that address reaches NA before A's first direct datagram to B leaves it, NA records
B's datagram as a flow of its own, and A's later flow to B can no longer use port 51821: masquerade picks
another port. The mapping towards B then differs from the reflexive address B was given.
"""
import os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from topo import Topo, app4

for order in ("A first", "B first"):
    t = Topo(nat_a=True)
    t.relay_filter()
    t["A"].sh(f"ping -c 2 -i 0.2 {app4('B')}")
    print(order, "| R sees A at", t.endpoint("R", "A"), "| A's relayed endpoint at B", t.endpoint("B", "A"))
    if order == "A first":
        t.setep("A", "B", t.real("B")); t["A"].sh(f"ping -c 1 {app4('B')}", check=False)
        t.setep("B", "A", t.real("A")); t["B"].sh(f"ping -c 1 -W 1 {app4('A')}", check=False)
    else:
        t.setep("B", "A", t.real("A")); t["B"].sh(f"ping -c 1 -W 1 {app4('A')}", check=False)
        t.setep("A", "B", t.real("B")); t["A"].sh(f"ping -c 2 -i 0.2 {app4('B')}", check=False)
    time.sleep(0.3)
    print("   B's endpoint for A after direct traffic:", t.endpoint("B", "A"))
    print("   NA conntrack (udp):")
    for l in t.na.sh("cat /proc/net/nf_conntrack").splitlines():
        if "udp" in l:
            print("     ", " ".join(w for w in l.split() if w.startswith(("src=", "dst=", "sport=", "dport=", "["))))
    t.close()
