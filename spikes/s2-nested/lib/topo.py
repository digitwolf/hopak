"""Three-host topology for spike S2: A, relay R, B, each its own network namespace, joined by an "internet"
namespace I (the namespace this process runs in, created by `unshare -Urn`). Nothing here touches the host's
network namespace: the script refuses to run unless it is inside a fresh user namespace.

Addresses follow DESIGN.md sections 7.1 and 7.2 with mesh4 100.80.7.0/24, ula fd5e:1c2b:3a49::/48,
relay R = node 1, A = node 3, B = node 5.
"""
import os
import pickle
import secrets
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import nl  # noqa: E402

ULA = "fd5e:1c2b:3a49"
MESH4 = "100.80.7"
PORT = 51821
NODES = {"R": 1, "A": 3, "B": 5}
# underlay per host: (v4 addr, v4 gw, v6 addr, v6 gw, I-side ifname)
UNDER = {
    "A": ("192.0.2.2", "192.0.2.1", "2001:db8:a::2", "2001:db8:a::1", "ia"),
    "R": ("192.0.2.66", "192.0.2.65", "2001:db8:1::2", "2001:db8:1::1", "ir"),
    "B": ("192.0.2.130", "192.0.2.129", "2001:db8:b::2", "2001:db8:b::1", "ib"),
}
TP = f"{ULA}:{0x1000 + NODES['R']:x}"  # transport prefix of relay 1: fd5e:1c2b:3a49:1001


def app4(n):
    return f"{MESH4}.{NODES[n]}"


def app6(n):
    return f"{ULA}::{NODES[n]:x}"


def tr(n):
    """n's transport address in R's prefix."""
    return f"{TP}::{NODES[n]:x}"


def refuse_outside_userns():
    with open("/proc/self/uid_map") as f:
        m = f.read().split()
    if m[:3] == ["0", "0", "4294967295"]:
        sys.exit("refusing: not inside an unprivileged user namespace (run through run.sh / unshare -Urn)")


def sh(cmd, ns=None, check=True):
    argv = ["sh", "-c", cmd]
    if ns is not None:
        argv = ["nsenter", "-t", str(ns.pid), "-n"] + argv
    r = subprocess.run(argv, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"[{getattr(ns, 'name', 'I')}] {cmd}\n{r.stdout}{r.stderr}")
    return r.stdout


def _die_with_parent():
    import ctypes
    ctypes.CDLL(None).prctl(1, 9)  # PR_SET_PDEATHSIG, SIGKILL


class NS:
    def __init__(self, name):
        self.name = name
        self.proc = subprocess.Popen(["unshare", "-n", "sleep", "infinity"], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.DEVNULL, preexec_fn=_die_with_parent)
        for _ in range(100):
            if os.readlink(f"/proc/{self.proc.pid}/ns/net") != os.readlink("/proc/self/ns/net"):
                break
            time.sleep(0.01)
        self.pid = self.proc.pid

    def sh(self, cmd, check=True):
        return sh(cmd, self, check)

    def call(self, func, *args, **kw):
        """Runs func in a forked child that has joined this namespace; returns its result."""
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                fd = os.open(f"/proc/{self.pid}/ns/net", os.O_RDONLY)
                os.setns(fd, os.CLONE_NEWNET)
                res = ("ok", func(*args, **kw))
            except BaseException as e:  # report to parent
                res = ("err", repr(e))
            with os.fdopen(w, "wb") as f:
                pickle.dump(res, f)
            os._exit(0)
        os.close(w)
        with os.fdopen(r, "rb") as f:
            data = f.read()
        os.waitpid(pid, 0)
        st, val = pickle.loads(data)
        if st != "ok":
            raise RuntimeError(f"[{self.name}] {val}")
        return val

    def popen(self, argv, **kw):
        return subprocess.Popen(["nsenter", "-t", str(self.pid), "-n"] + argv, **kw)

    def kill(self):
        self.proc.kill()
        self.proc.wait()


# ------------------------------------------------------------------ WireGuard config (runs inside a host ns)
def _wg_configure(priv, port):
    w = nl.WG()
    w.set_device(private_key=priv, port=port)
    return w.dump()["public_key"]


def _wg_peer(pub, endpoint, allowed, keepalive):
    nl.WG().set_device(peers=[nl.WG.peer(pub, endpoint=endpoint, allowed=allowed, keepalive=keepalive,
                                         replace_allowed=True)])


def _wg_setep(pub, endpoint):
    nl.WG().set_endpoint(pub, endpoint)


def _wg_dump():
    return nl.WG().dump()


class Topo:
    def __init__(self, underlay="4", mtu=1360, nat_a=False):
        """nat_a: A sits behind a NAT namespace NA (nftables masquerade, IPv4 underlay only); A's address on
        the underlay is then NA's, 192.0.2.2, with the port masquerade gives it."""
        refuse_outside_userns()
        self.nat_a = nat_a
        self.extra = []
        self.under = underlay
        self.mtu = mtu
        sh("ip link set lo up")
        self.ns = {n: NS(n) for n in ("A", "R", "B")}
        self.keys = {}
        self.pub = {}
        self._underlay()
        self._wireguard()

    def __getitem__(self, n):
        return self.ns[n]

    def real(self, n):
        u = UNDER[n]
        return (u[0], PORT) if self.under == "4" else (u[2], PORT)

    def handle(self, n):
        return (tr(n), PORT)

    def _underlay(self):
        sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        for n, (a4, g4, a6, g6, iname) in UNDER.items():
            h = self.ns[n]
            if n == "A" and self.nat_a:
                na = NS("NA")
                self.extra.append(na)
                sh(f"ip link add {iname} type veth peer name wan netns {na.pid}")
                sh(f"ip addr add {g4}/26 dev {iname}; ip link set {iname} up")
                na.sh(f"ip link set lo up; ip addr add {a4}/26 dev wan; ip link set wan up; ip route add default via {g4};"
                      f" ip link add lan type veth peer name eth0 netns {h.pid}; ip addr add 10.0.0.1/24 dev lan;"
                      " ip link set lan up; sysctl -qw net.ipv4.ip_forward=1")
                na.sh("""nft -f - <<'EOF'
table ip nat {
  chain postrouting { type nat hook postrouting priority srcnat; oifname wan masquerade; }
}
EOF""")
                h.sh("ip link set lo up; ip addr add 10.0.0.2/24 dev eth0; ip link set eth0 up;"
                     " ip route add default via 10.0.0.1")
                self.na = na
                continue
            sh(f"ip link add {iname} type veth peer name eth0 netns {h.pid}")
            p4 = a4.rsplit(".", 1)[0] + "." + str(int(g4.rsplit(".", 1)[1]))
            sh(f"ip addr add {g4}/26 dev {iname}; ip -6 addr add {g6}/64 dev {iname} nodad; ip link set {iname} up")
            h.sh(f"ip link set lo up; ip addr add {a4}/26 dev eth0; ip -6 addr add {a6}/64 dev eth0 nodad;"
                 f" ip link set eth0 up; ip route add default via {g4}; ip -6 route add default via {g6}")
            del p4

    def _wireguard(self):
        for n, h in self.ns.items():
            h.sh(f"ip link add wgm0 type wireguard; ip link set wgm0 mtu {self.mtu} up")
            priv = bytearray(secrets.token_bytes(32))
            priv[0] &= 248
            priv[31] = (priv[31] & 127) | 64
            self.keys[n] = bytes(priv)
            self.pub[n] = h.call(_wg_configure, bytes(priv), PORT)
        R, A, B = self.ns["R"], self.ns["A"], self.ns["B"]
        # addresses (section 7.1)
        R.sh(f"ip addr add {app4('R')}/32 dev wgm0; ip -6 addr add {app6('R')}/128 dev wgm0 nodad")
        for n in ("A", "B"):
            self.ns[n].sh(f"ip addr add {app4(n)}/32 dev wgm0; ip -6 addr add {app6(n)}/128 dev wgm0 nodad;"
                          f" ip -6 addr add {tr(n)}/128 dev wgm0 nodad")
        # peers (section 7.2)
        for n in ("A", "B"):
            R.call(_wg_peer, self.pub[n], None, [f"{app4(n)}/32", f"{app6(n)}/128", f"{tr(n)}/128"], 0)
            self.ns[n].call(_wg_peer, self.pub["R"], self.real("R"),
                            [f"{app4('R')}/32", f"{app6('R')}/128", f"{TP}::/64"], 25)
        A.call(_wg_peer, self.pub["B"], self.handle("B"), [f"{app4('B')}/32", f"{app6('B')}/128"], 0)
        # B starts with no endpoint for A: it must learn it by roaming (receiver roaming, test a)
        B.call(_wg_peer, self.pub["A"], None, [f"{app4('A')}/32", f"{app6('A')}/128"], 0)
        # routes (section 7.3); a relay also routes its own transport prefix to wgm0
        for h in self.ns.values():
            h.sh(f"ip route add {MESH4}.0/24 dev wgm0 mtu 1280 advmss 1160 proto 87;"
                 f" ip -6 route add {ULA}::/64 dev wgm0 mtu 1280 advmss 1140 proto 87;"
                 f" ip -6 route add {TP}::/64 dev wgm0 proto 87")
        # R: per-interface forwarding only; all.forwarding stays 0
        R.sh("sysctl -qw net.ipv6.conf.wgm0.force_forwarding=1")

    def relay_filter(self, policy="drop", pair_rule=True):
        """R's forward chain (section 8.3): default drop, wgm0->wgm0 UDP 51821 between the pair's transport
        addresses, with counters."""
        rule = (f"iifname wgm0 oifname wgm0 ip6 saddr {{ {tr('A')}, {tr('B')} }} ip6 daddr {{ {tr('A')}, {tr('B')} }}"
                f" udp sport {PORT} udp dport {PORT} counter accept") if pair_rule else ""
        self.ns["R"].sh(f"""nft -f - <<'EOF'
table inet relay {{}}
delete table inet relay
table inet relay {{
  chain forward {{ type filter hook forward priority filter - 10; policy {policy};
    {rule}
    counter comment "dropped"
  }}
}}
EOF""")

    def node_filter(self, n, pin_first=True, nested_accept=True):
        """The parts of a node's input chain (section 8.3) that nesting and pins need, with counters."""
        pin = f"iifname wgm0 udp dport {PORT} ip6 saddr @pinned counter drop"
        ct = "ct state established ct direction reply counter accept"
        first, second = (pin, ct) if pin_first else (ct, pin)
        acc = f"iifname wgm0 ip6 saddr {TP}::/64 udp dport {PORT} counter accept" if nested_accept else ""
        self.ns[n].sh(f"""nft -f - <<'EOF'
table inet wgmesh {{}}
delete table inet wgmesh
table inet wgmesh {{
  set pinned {{ type ipv6_addr; flags timeout; }}
  chain input {{ type filter hook input priority filter - 10; policy accept;
    iifname != wgm0 return
    {first}
    {second}
    {acc}
    iifname wgm0 ip6 daddr {tr(n)} udp dport != {PORT} counter drop
  }}
}}
EOF""")

    def wg(self, n):
        return self.ns[n].call(_wg_dump)

    def setep(self, n, peer, ep):
        self.ns[n].call(_wg_setep, self.pub[peer], ep)

    def endpoint(self, n, peer):
        return self.wg(n)["peers"][self.pub[peer]].get("endpoint")

    def close(self):
        for h in list(self.ns.values()) + self.extra:
            h.kill()
        for n, u in UNDER.items():
            sh(f"ip link del {u[4]}", check=False)


LIB = os.path.dirname(os.path.abspath(__file__))


def tool(ns, script, *args):
    """Starts lib/<script> with args in namespace ns (None = I) and waits for its 'ready' line."""
    argv = [sys.executable, os.path.join(LIB, script)] + [str(a) for a in args]
    p = ns.popen(argv, stdout=subprocess.PIPE, text=True) if ns is not None else \
        subprocess.Popen(argv, stdout=subprocess.PIPE, text=True)
    line = p.stdout.readline()
    if "ready" not in line:
        raise RuntimeError(f"{script} {args} did not start: {line!r}")
    return p


def stop(*procs):
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait(timeout=30)
