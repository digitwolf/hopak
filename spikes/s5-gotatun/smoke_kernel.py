"""Spoke mode against kernel WireGuard: the spoke engine (ios/spoke-engine, through its Linux harness
`spoke-smoke`) as a stock-app spoke of a kernel `wgm-gw0`, configured as the agent configures a gateway for a
spoke (DESIGN.md sections 5.7, 7.2, 9.1 and 9.2: port 51820, MTU 1280, the spoke's /32 and /128, its
preshared key, keepalive 0, no endpoint).

Two nested network namespaces, HUB and SPOKE, joined by one veth pair with documentation addresses
(192.0.2.0/24, 2001:db8::/64), inside the unprivileged user and network namespace run.sh creates. Nothing
touches the host's namespaces. Keys are generated at run time; the spoke's text reaches the harness over an
inherited pipe and is never written to disk or printed.

Checks, in order: the handshake starts without traffic (keepalive), ping both ways over IPv4 and IPv6, a
1280-byte packet each way with DF set, the kernel sees the spoke's real source; `net-changed` moves the hub
to a new source port without a new handshake; a new endpoint (the hub's IPv6 address) is used and the hub
roams to it; sleep and wake; stop within 2 s. Prints one JSON line per check and a summary.

Usage (through run.sh): ./run.sh smoke_kernel.py [path/to/spoke-smoke]
"""
import base64
import json
import os
import queue
import secrets
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "s2-nested", "lib"))
import nl  # noqa: E402
import topo  # noqa: E402

DEFAULT_BIN = os.path.join(HERE, "..", "..", "ios", "spoke-engine", "target", "release", "examples", "spoke-smoke")
PORT = 51820
HUB4, SPOKE4 = "100.80.7.1", "100.80.7.20"
HUB6, SPOKE6 = "fd5e:1c2b:3a49::1", "fd5e:1c2b:3a49::14"
RESULTS = []


def check(name, ok, **detail):
    RESULTS.append((name, bool(ok)))
    print(json.dumps({"check": name, "ok": bool(ok), **detail}), flush=True)


def b64(key):
    return base64.b64encode(key).decode()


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
    w = nl.WG("wgm-gw0")
    peer = nl.WG.peer(spoke_pub, allowed=[f"{SPOKE4}/32", f"{SPOKE6}/128"], replace_allowed=True)
    peer += nl.nla(nl.WGPEER_A_PRESHARED_KEY, psk)
    w.set_device(private_key=hub_priv, port=PORT, peers=[peer])
    return w.dump()["public_key"]


def _hub_peer():
    dev = nl.WG("wgm-gw0").dump()
    (peer,) = dev["peers"].values()
    return {"endpoint": peer.get("endpoint"), "handshake": peer.get("handshake", 0.0),
            "rx": peer.get("rx", 0), "tx": peer.get("tx", 0)}


class Harness:
    def __init__(self, ns, binary, text, endpoint):
        r, w = os.pipe()
        os.write(w, text.encode())
        os.close(w)
        # The harness's log lines (no key ever reaches them); results/**/logs/ is gitignored.
        os.makedirs(os.path.join(HERE, "results", "logs"), exist_ok=True)
        self.log = open(os.path.join(HERE, "results", "logs", "smoke-spoke.log"), "w")
        self.proc = ns.popen([binary, "--config", f"/proc/self/fd/{r}", "--endpoint", endpoint,
                              "--tun", "wgspoke0", "--configure"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log,
                             pass_fds=(r,), text=True, bufsize=1)
        os.close(r)
        self.lines = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.status = {}

    def _read(self):
        for line in self.proc.stdout:
            self.lines.put(json.loads(line))
        self.lines.put(None)

    def event(self, kind, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                item = self.lines.get(timeout=max(0.0, deadline - time.monotonic()))
            except queue.Empty:
                break
            if item is None:
                raise RuntimeError("harness exited")
            if "state" in item:
                self.status = item
            if item.get("event") == kind:
                return item
        raise TimeoutError(kind)

    def drain(self):
        """Consumes every line already printed, so that the next event or status is a fresh one."""
        while True:
            try:
                item = self.lines.get_nowait()
            except queue.Empty:
                return
            if item is None:
                raise RuntimeError("harness exited")
            if "state" in item:
                self.status = item

    def send(self, line):
        self.drain()
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def wait_status(self, pred, timeout=5.0):
        """Asks for the status until one satisfies `pred`; every line read is checked, none is skipped."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            self.send("status")
            until = time.monotonic() + 0.3
            while time.monotonic() < until:
                try:
                    item = self.lines.get(timeout=max(0.0, until - time.monotonic()))
                except queue.Empty:
                    break
                if item is None:
                    raise RuntimeError("harness exited")
                if "state" in item:
                    self.status = item
                    if pred(item):
                        return item
        return None


def ping(ns, dst, size=None, count=3):
    cmd = f"ping -c {count} -i 0.2 -W 2 -q"
    if size is not None:
        cmd += f" -M do -s {size}"
    r = subprocess.run(["nsenter", "-t", str(ns.pid), "-n", "sh", "-c", f"{cmd} {dst}"], capture_output=True,
                       text=True)
    return r.returncode == 0, r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip()


def main():
    topo.refuse_outside_userns()
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else DEFAULT_BIN)
    if not os.access(binary, os.X_OK):
        sys.exit(f"build the harness first: cargo build --release --example spoke-smoke ({binary})")
    hub, spoke = topo.NS("HUB"), topo.NS("SPOKE")
    try:
        topo.sh(f"ip link add vh netns {hub.pid} type veth peer name vs netns {spoke.pid}")
        for ns, dev, v4, v6 in ((hub, "vh", "192.0.2.1", "2001:db8::1"), (spoke, "vs", "192.0.2.2", "2001:db8::2")):
            ns.sh(f"ip link set lo up && ip addr add {v4}/24 dev {dev} && "
                  f"ip -6 addr add {v6}/64 dev {dev} nodad && ip link set {dev} up")

        hub_priv, spoke_priv, psk = (secrets.token_bytes(32) for _ in range(3))
        spoke_pub = hub.call(_public_of, spoke_priv)
        hub.sh("ip link add wgm-gw0 type wireguard && ip link set wgm-gw0 mtu 1280")
        hub_pub = hub.call(_hub_configure, hub_priv, spoke_pub, psk)
        hub.sh(f"ip addr add {HUB4}/24 dev wgm-gw0 && ip -6 addr add {HUB6}/64 dev wgm-gw0 nodad && "
               "ip link set wgm-gw0 up")

        text = (f"[Interface]\nPrivateKey = {b64(spoke_priv)}\nAddress = {SPOKE4}/32, {SPOKE6}/128\nMTU = 1280\n\n"
                f"[Peer]\nPublicKey = {b64(hub_pub)}\nPresharedKey = {b64(psk)}\nEndpoint = 192.0.2.1:{PORT}\n"
                f"AllowedIPs = 100.80.7.0/24, fd5e:1c2b:3a49::/64\nPersistentKeepalive = 25\n")
        del hub_priv, spoke_priv, psk
        t0 = time.monotonic()
        h = Harness(spoke, binary, text, f"192.0.2.1:{PORT}")
        del text
        started = h.event("started")
        check("started", True, ms=started["ms"])

        st = h.wait_status(lambda s: s["handshake_age_s"] is not None, timeout=5)
        check("handshake without traffic", st is not None, s=round(time.monotonic() - t0, 3))
        kernel = hub.call(_hub_peer)
        port = h.status.get("local_port")
        check("kernel sees the spoke's source", kernel["endpoint"] == ("192.0.2.2", port),
              endpoint=kernel["endpoint"], local_port=port)

        for name, ns, dst, size in (("ping spoke->hub v4", spoke, HUB4, None), ("ping spoke->hub v6", spoke, HUB6, None),
                                    ("ping hub->spoke v4", hub, SPOKE4, None), ("ping hub->spoke v6", hub, SPOKE6, None),
                                    ("1280 B spoke->hub v4 DF", spoke, HUB4, 1252), ("1280 B hub->spoke v4 DF", hub, SPOKE4, 1252),
                                    ("1280 B spoke->hub v6", spoke, HUB6, 1232), ("1280 B hub->spoke v6", hub, SPOKE6, 1232)):
            ok, line = ping(ns, dst, size)
            check(name, ok, result=line)

        before = hub.call(_hub_peer)
        h.send("net-changed")
        st = h.wait_status(lambda s: s["local_port"] not in (None, port), timeout=3)
        new_port = st["local_port"] if st else None
        deadline, roamed = time.monotonic() + 2, None
        while time.monotonic() < deadline:
            k = hub.call(_hub_peer)
            if k["endpoint"] == ("192.0.2.2", new_port):
                roamed = round(2 - (deadline - time.monotonic()), 3)
                break
            time.sleep(0.05)
        after = hub.call(_hub_peer)
        check("net-changed: hub roams to the new socket without data", roamed is not None,
              old_port=port, new_port=new_port, roam_s=roamed)
        check("net-changed: session kept (no new handshake)", after["handshake"] == before["handshake"])
        ok, line = ping(spoke, HUB4)
        check("ping after net-changed", ok, result=line)

        h.send(f"endpoint [2001:db8::1]:{PORT}")
        deadline, v6 = time.monotonic() + 3, None
        while time.monotonic() < deadline:
            k = hub.call(_hub_peer)
            if k["endpoint"] and k["endpoint"][0] == "2001:db8::2":
                v6 = k["endpoint"]
                break
            time.sleep(0.05)
        check("set endpoint to IPv6: hub roams to the IPv6 source", v6 is not None, endpoint=v6)
        ok, line = ping(spoke, HUB6)
        check("ping after the endpoint change", ok, result=line)

        h.send("sleep")
        done = h.event("done")
        st = h.wait_status(lambda s: s["state"] == "suspended", timeout=2)
        check("sleep returns and suspends", st is not None and st["local_port"] is None, ms=done["ms"])
        h.send("wake")
        st = h.wait_status(lambda s: s["state"] == "running" and s["handshake_age_s"] is not None, timeout=5)
        check("wake: fresh handshake", st is not None)
        ok, line = ping(spoke, HUB4)
        check("ping after wake", ok, result=line)
        ok, line = ping(hub, SPOKE6)
        check("ping hub->spoke after wake", ok, result=line)

        final = h.wait_status(lambda s: True, timeout=2)
        h.send("stop")
        stopped = h.event("stopped")
        check("stop within 2 s", stopped["ms"] < 2000, ms=stopped["ms"])
        h.proc.wait(timeout=5)
        check("harness exits cleanly", h.proc.returncode == 0, rc=h.proc.returncode)
        print(json.dumps({"final_status": final}), flush=True)
    finally:
        hub.kill()
        spoke.kill()
    failed = [name for name, ok in RESULTS if not ok]
    print(json.dumps({"passed": len(RESULTS) - len(failed), "failed": failed}), flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
