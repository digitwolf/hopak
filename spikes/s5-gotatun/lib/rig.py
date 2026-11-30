"""The S5 spoke rig: namespaces I (the internet), H (the hub), N1 (a home NAT) and P (the phone), the hub's
kernel `wgm-gw0` configured as the agent configures a gateway for a spoke, and a wrapper around the engine's
Linux harness (`ios/spoke-engine/examples/spoke-smoke.rs`) running in P on a TUN.

Reuses spikes/s2-nested/lib (imported from there, not copied): `topo.NS`, `topo.sh` and
`topo.refuse_outside_userns` for the namespaces, `nl.WG` for kernel WireGuard over generic netlink, `sniff`
for captures, `traffic` for TCP bulk. New here: the topology, the hub, the spoke text in the exact format of
bin/wgmesh/src/stock.rs, the harness wrapper, and `flood.py` (a sink that counts in bins, for floods too big
for S2's per-packet sink).

Addresses (documentation ranges only):
  I-H      I ih  192.0.2.1/26   2001:db8:1::1/64     H eth0 192.0.2.2/26  2001:db8:1::2/64  (hub endpoint)
  I-N1     I in1 192.0.2.65/26                       N1 wan 192.0.2.66/26 (masquerade), lan 10.0.1.1/24
  N1-P     P w1  10.0.1.2/24, default via 10.0.1.1   (home Wi-Fi behind NAT, IPv4 only)
  I-N2     I in2 192.0.2.129/26                      N2 wan 192.0.2.130/26, lan 10.0.2.1/24 (second Wi-Fi)
  N2-P     P w2  10.0.2.2/24
  I-P      I ic  2001:db8:c::1/64                    P c0 2001:db8:c::2/64 (cellular, IPv6 only)
  H-L      H lan 198.51.100.1/24 2001:db8:5::1/64    L eth0 198.51.100.2/24 2001:db8:5::2/64 (a LAN host)
Mesh (DESIGN.md 7.1, 9.1, 9.2): mesh4 100.80.7.0/24, ULA app prefix fd5e:1c2b:3a49::/64; hub app addresses
100.80.7.1/32 and fd5e:1c2b:3a49::1/128 on a dummy `wgm0` (standing in for the mesh interface, as on a real
gateway), spoke 100.80.7.20/32 and fd5e:1c2b:3a49::14/128, routed `dev wgm-gw0 src <hub app address>`.
"""
import base64
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time

SPIKE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LIB = os.path.join(SPIKE, "lib")
S2LIB = os.path.normpath(os.path.join(SPIKE, "..", "s2-nested", "lib"))
sys.path.insert(0, S2LIB)
import nl  # noqa: E402
import sniff  # noqa: E402
import topo  # noqa: E402

NS = topo.NS
sh = topo.sh
BIN = os.path.normpath(os.path.join(SPIKE, "..", "..", "ios", "spoke-engine", "target", "release", "examples",
                                    "spoke-smoke"))
RESULTS = os.path.join(SPIKE, "results")
PORT = 51820
HUB_EP4, HUB_EP6 = "192.0.2.2", "2001:db8:1::2"
N1_WAN, N2_WAN, CELL6 = "192.0.2.66", "192.0.2.130", "2001:db8:c::2"
HUB4, HUB6 = "100.80.7.1", "fd5e:1c2b:3a49::1"
SPOKE4, SPOKE6 = "100.80.7.20", "fd5e:1c2b:3a49::14"
MESH4, APP6 = "100.80.7.0/24", "fd5e:1c2b:3a49::/64"
LAN4, LAN6 = "198.51.100.2", "2001:db8:5::2"
TUN = "wgspoke0"


def b64(key):
    return base64.b64encode(key).decode()


def stock_text(private, hub_pub, psk, endpoint="home.example.net:51820", mtu=1280):
    """The spoke's wg-quick text, line for line as bin/wgmesh/src/stock.rs renders it."""
    return (f"[Interface]\nPrivateKey = {b64(private)}\nAddress = {SPOKE4}/32, {SPOKE6}/128\nMTU = {mtu}\n"
            f"\n[Peer]\nPublicKey = {b64(hub_pub)}\nPresharedKey = {b64(psk)}\nEndpoint = {endpoint}\n"
            f"AllowedIPs = {MESH4}, {APP6}\nPersistentKeepalive = 25\n")


def rel(path):
    """A path relative to the spike folder, for anything written to results (no home directory in files)."""
    return os.path.relpath(path, SPIKE)


def out_dir(name):
    d = os.path.join(RESULTS, name)
    os.makedirs(os.path.join(RESULTS, "logs"), exist_ok=True)
    os.makedirs(d, exist_ok=True)
    return d


def save(test, data, name="summary.json"):
    path = os.path.join(out_dir(test), name)
    with open(path, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    return path


# ------------------------------------------------------------------ inside H (run through NS.call)
def _public_of(private):
    """The kernel computes X25519 for us: a scratch WireGuard link with the key, dumped and deleted."""
    topo.sh("ip link add wgtmp type wireguard")
    try:
        w = nl.WG("wgtmp")
        w.set_device(private_key=private)
        return w.dump()["public_key"]
    finally:
        topo.sh("ip link del wgtmp")


def _hub_configure(hub_priv, spoke_pub, psk):
    """What the agent installs for a spoke (DESIGN.md 5.7, 7.2, 9.2): port 51820, the spoke's /32 and /128,
    its preshared key, keepalive 0, no endpoint."""
    w = nl.WG("wgm-gw0")
    peer = nl.WG.peer(spoke_pub, allowed=[f"{SPOKE4}/32", f"{SPOKE6}/128"], keepalive=0, replace_allowed=True)
    peer += nl.nla(nl.WGPEER_A_PRESHARED_KEY, psk)
    w.set_device(private_key=hub_priv, port=PORT, peers=[peer])
    return w.dump()["public_key"]


def _hub_peer():
    try:
        dev = nl.WG("wgm-gw0").dump()
    except OSError:
        return None
    if not dev["peers"]:
        return None
    (peer,) = dev["peers"].values()
    return {"endpoint": peer.get("endpoint"), "handshake": peer.get("handshake", 0.0),
            "rx": peer.get("rx", 0), "tx": peer.get("tx", 0)}


class Rig:
    def __init__(self, lan=False):
        topo.refuse_outside_userns()
        sh("ip link set lo up; sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1")
        self.extra = []
        self.H = NS("H")
        self.N1 = NS("N1")
        self.P = NS("P")
        sh(f"ip link add ih type veth peer name eth0 netns {self.H.pid};"
           " ip addr add 192.0.2.1/26 dev ih; ip -6 addr add 2001:db8:1::1/64 dev ih nodad; ip link set ih up")
        self.H.sh(f"ip link set lo up; ip addr add {HUB_EP4}/26 dev eth0; ip -6 addr add {HUB_EP6}/64 dev eth0 nodad;"
                  " ip link set eth0 up; ip route add default via 192.0.2.1; ip -6 route add default via 2001:db8:1::1")
        self.P.sh("ip link set lo up")
        self._nat(self.N1, "in1", "192.0.2.65", N1_WAN, "10.0.1", "w1")
        self.hub_priv, self.spoke_priv, self.psk = (secrets.token_bytes(32) for _ in range(3))
        self.spoke_pub = self.H.call(_public_of, self.spoke_priv)
        self.hub_pub = None
        self.hub_up()
        self.L = None
        if lan:
            self.L = NS("L")
            self.H.sh(f"sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1;"
                      f" ip link add lan type veth peer name eth0 netns {self.L.pid};"
                      " ip addr add 198.51.100.1/24 dev lan; ip -6 addr add 2001:db8:5::1/64 dev lan nodad;"
                      " ip link set lan up")
            self.L.sh(f"ip link set lo up; ip addr add {LAN4}/24 dev eth0; ip -6 addr add {LAN6}/64 dev eth0 nodad;"
                      " ip link set eth0 up; ip route add default via 198.51.100.1;"
                      " ip -6 route add default via 2001:db8:5::1")

    def _nat(self, n, iname, gw, wan, lan, pname, metric=None):
        """A NAT router namespace `n` between I and P (nftables masquerade, as S2's Topo(nat_a=True))."""
        sh(f"ip link add {iname} type veth peer name wan netns {n.pid}; ip addr add {gw}/26 dev {iname};"
           f" ip link set {iname} up")
        n.sh(f"ip link set lo up; ip addr add {wan}/26 dev wan; ip link set wan up; ip route add default via {gw};"
             f" ip link add lan type veth peer name {pname} netns {self.P.pid}; ip addr add {lan}.1/24 dev lan;"
             " ip link set lan up; sysctl -qw net.ipv4.ip_forward=1")
        n.sh("""nft -f - <<'EOF'
table ip nat {
  chain postrouting { type nat hook postrouting priority srcnat; oifname wan masquerade; }
}
EOF""")
        m = f" metric {metric}" if metric else ""
        self.P.sh(f"ip addr add {lan}.2/24 dev {pname}; ip link set {pname} up; ip route add default via {lan}.1{m}")

    # ---------------------------------------------------------------- the hub
    def hub_up(self):
        """Creates `wgm-gw0` with the hub's key (the same key every time) and the spoke, and the routes."""
        self.H.sh("ip link show wgm0 >/dev/null 2>&1 || { ip link add wgm0 type dummy;"
                  f" ip addr add {HUB4}/32 dev wgm0; ip -6 addr add {HUB6}/128 dev wgm0 nodad; ip link set wgm0 up; }}")
        self.H.sh("ip link add wgm-gw0 type wireguard; ip link set wgm-gw0 mtu 1280")
        pub = self.H.call(_hub_configure, self.hub_priv, self.spoke_pub, self.psk)
        assert self.hub_pub in (None, pub)
        self.hub_pub = pub
        self.H.sh(f"ip link set wgm-gw0 up; ip route add {SPOKE4}/32 dev wgm-gw0 src {HUB4} proto 87;"
                  f" ip -6 route add {SPOKE6}/128 dev wgm-gw0 src {HUB6} proto 87")

    def hub_down(self):
        self.H.sh("ip link del wgm-gw0")

    def hub_peer(self):
        return self.H.call(_hub_peer)

    def text(self, endpoint="home.example.net:51820"):
        return stock_text(self.spoke_priv, self.hub_pub, self.psk, endpoint)

    # ---------------------------------------------------------------- moving the phone
    def add_wifi2(self):
        self.N2 = NS("N2")
        self.extra.append(self.N2)
        self._nat(self.N2, "in2", "192.0.2.129", N2_WAN, "10.0.2", "w2", metric=50)

    def add_cell(self):
        sh(f"ip link add ic type veth peer name c0 netns {self.P.pid}; ip -6 addr add 2001:db8:c::1/64 dev ic nodad;"
           " ip link set ic up")
        self.P.sh(f"ip -6 addr add {CELL6}/64 dev c0 nodad; ip link set c0 up; ip -6 route add default via 2001:db8:c::1")

    def drop_wifi1(self):
        self.P.sh("ip link del w1")

    def close(self):
        for ns in [self.H, self.N1, self.P] + self.extra + ([self.L] if self.L else []):
            ns.kill()
        for i in ("ih", "in1", "in2", "ic"):
            sh(f"ip link del {i}", check=False)


# ------------------------------------------------------------------ the harness
class Spoke:
    """The engine's Linux harness in P. The configuration text goes through an inherited pipe; it is never
    written to disk, passed in argv or printed. Every JSON line the harness prints is kept with its arrival
    time in `self.lines`."""

    def __init__(self, ns, text, endpoint=f"{HUB_EP4}:{PORT}", log="spoke", extra=(), binary=BIN):
        if not os.access(binary, os.X_OK):
            sys.exit(f"build the harness first: (cd ios/spoke-engine && cargo build -j 4 --release --example "
                     f"spoke-smoke)")
        r, w = os.pipe()
        os.write(w, text.encode())
        os.close(w)
        out_dir("logs")
        self.log = open(os.path.join(RESULTS, "logs", f"{log}.log"), "w")
        self.t_spawn = time.time()
        # The harness dies with the rig (PR_SET_PDEATHSIG survives nsenter's exec), besides stopping at the
        # end of its standard input.
        self.proc = ns.popen([binary, "--config", f"/proc/self/fd/{r}", "--endpoint", endpoint, "--tun", TUN,
                              "--configure", "--status-every", "0", "--linger", *extra],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                             pass_fds=(r,), text=True, bufsize=1, preexec_fn=topo._die_with_parent)
        os.close(r)
        self.q = queue.Queue()
        self.lines = []
        threading.Thread(target=self._read, daemon=True).start()
        self.started = self.wait_event("started", 5)

    def _read(self):
        for line in self.proc.stdout:
            item = json.loads(line)
            item["_t"] = time.time()
            self.lines.append(item)
            self.q.put(item)
        self.q.put(None)

    def wait_event(self, kind, timeout=5.0, command=None):
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(kind)
            try:
                item = self.q.get(timeout=left)
            except queue.Empty:
                raise TimeoutError(kind)
            if item is None:
                raise RuntimeError("harness exited")
            if item.get("event") == kind and (command is None or item.get("command") == command):
                return item
            if item.get("event") == "error" and item.get("command") == command:
                raise RuntimeError(f"{command}: {item['error']}")

    def cmd(self, line, timeout=5.0):
        """Sends one command and returns (done event, the lines printed in between)."""
        mark = len(self.lines)
        t = time.time()
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        done = self.wait_event("done", timeout, command=line)
        done["_sent"] = t
        between = [x for x in self.lines[mark:] if x is not done and x.get("event") is None or
                   x.get("event") == "mem"]
        return done, between

    def status(self):
        done, items = self.cmd("status")
        st = [x for x in items if "state" in x][-1]
        st["_ms"] = done["ms"]
        return st

    def mem(self):
        _, items = self.cmd("mem")
        return [x for x in items if x.get("event") == "mem"][-1]

    def wait(self, pred, timeout=5.0, every=0.05):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            st = self.status()
            if pred(st):
                return st
            time.sleep(every)
        return None

    def stop(self, timeout=5.0):
        self.proc.stdin.write("stop\n")
        self.proc.stdin.flush()
        t = time.time()
        ev = self.wait_event("stopped", timeout)
        ev["_wall_ms"] = round((ev["_t"] - t) * 1000, 1)
        return ev

    def quit(self):
        try:
            self.proc.stdin.write("quit\n")
            self.proc.stdin.flush()
            self.proc.stdin.close()
        except (BrokenPipeError, ValueError):
            pass
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        self.log.close()
        return self.proc.returncode


# ------------------------------------------------------------------ traffic helpers
def tool(ns, script, *args):
    """Starts a traffic tool (lib/<script> here, else S2's) in namespace ns and waits for its 'ready' line.
    The tool gets SIGKILL when the rig exits (PR_SET_PDEATHSIG), so a rig that fails half-way leaves no
    flood sender burning a core and holding a namespace open."""
    path = os.path.join(LIB, script)
    if not os.path.exists(path):
        path = os.path.join(S2LIB, script)
    argv = [sys.executable, path] + [str(a) for a in args]
    p = ns.popen(argv, stdout=subprocess.PIPE, text=True, preexec_fn=topo._die_with_parent) if ns is not None \
        else subprocess.Popen(argv, stdout=subprocess.PIPE, text=True, preexec_fn=topo._die_with_parent)
    line = p.stdout.readline()
    if "ready" not in line:
        raise RuntimeError(f"{script} {args} did not start: {line!r}")
    return p


def stop(*procs):
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait(timeout=60)


def load(path):
    with open(path) as f:
        return json.load(f)


def ping(ns, dst, size=None, count=3, interval=0.2, df=True, quiet=True):
    """Pings `count` times; ok only if every echo came back (ping itself exits 0 on a single reply)."""
    cmd = f"ping -c {count} -i {interval} -W 2" + (" -q" if quiet else "")
    if size is not None:
        cmd += f" -s {size}" + (" -M do" if df else "")
    r = subprocess.run(["nsenter", "-t", str(ns.pid), "-n", "sh", "-c", f"{cmd} {dst}"], capture_output=True,
                       text=True)
    text = (r.stdout + r.stderr).strip()
    m = re.search(r"(\d+) received", text)
    received = int(m.group(1)) if m else 0
    return r.returncode == 0 and received == count, text


def poll(fn, pred, timeout, every=0.01):
    """Calls fn until pred(result); returns (result, seconds) or (None, None)."""
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        v = fn()
        if pred(v):
            return v, time.monotonic() - t0
        time.sleep(every)
    return None, None


def udp_snmp(pid):
    """The UDP counters of the network namespace process `pid` lives in (InErrors, RcvbufErrors, ...). They
    cover every socket of that namespace; `udp_sockets` tells the sockets apart."""
    with open(f"/proc/{pid}/net/snmp") as f:
        rows = [ln.split() for ln in f if ln.startswith("Udp:")]
    return dict(zip(rows[0][1:], map(int, rows[1][1:])))


def udp_sockets(pid):
    """The UDP sockets of the network namespace process `pid` lives in: {inode: (local port, drops)}, from
    /proc/<pid>/net/udp and udp6. `drops` is the socket's own count of datagrams it had no room for since it
    was created (the last column), so a socket that is replaced starts again at 0 under a new inode."""
    out = {}
    for table in ("udp", "udp6"):
        with open(f"/proc/{pid}/net/{table}") as f:
            next(f)
            for ln in f:
                col = ln.split()
                out[int(col[9])] = (int(col[1].rsplit(":", 1)[1], 16), int(col[12]))
    return out


class SocketDrops:
    """Per-socket drop counts of one port over a load, sampled as often as the caller likes. A socket that
    is replaced during the load (a resume binds a new one) is counted up to its last sample."""

    def __init__(self, pid, port_of):
        self.pid, self.port_of = pid, port_of
        self.base = {i: d for i, (p, d) in udp_sockets(pid).items() if p == port_of()}
        self.last = dict(self.base)

    def sample(self):
        port = self.port_of()
        for i, (p, d) in udp_sockets(self.pid).items():
            if p == port or i in self.last:
                self.last[i] = d

    def total(self):
        return sum(d - self.base.get(i, 0) for i, d in self.last.items())


def mib(n):
    return None if n is None else round(n / 1048576, 2)
