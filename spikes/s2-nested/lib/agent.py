"""A test driver for the upgrade exchange of DESIGN.md section 6.4, one side, one step of one round.

Runs inside a host namespace (A or B) as a separate process: `python3 agent.py CONFIG.json`. It owns no
WireGuard socket: it writes endpoints over generic netlink (lib/nl.py, like the kernel backend), pins over an
nf_tables netlink batch, talks in-band on UDP 8766 between app IPv6 addresses (section 13.4 framing), and logs
its own endpoint and counters for the peer every 10 ms from a second thread.

Config keys: me, peer_pub (hex), peer_tr, handle [ip, port], cand [ip, port], my_app6, peer_app6, T (start,
epoch seconds), attempts (offsets in s), t_pin, pin (bool), duration, out.
"""
import json
import os
import random
import select
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nl  # noqa: E402

PROBE, PROBEACK, COMMIT, COMMITACK = 1, 2, 6, 7
PIN_SETTLE = 0.002
HOLD_MIN, HOLD_MAX, HOLD_TICK = 0.004, 0.020, 0.002
INBAND = 8766


def enc(mtype, txid, rnd=None, step=None):
    b = b"\x09" + struct.pack("<Q", txid)
    if rnd is not None:
        b += b"\x11" + struct.pack("<Q", rnd) + b"\x18" + bytes([step])
    return bytes([1, mtype, 0, 0]) + b


def dec(d):
    if len(d) < 13 or d[0] != 1:
        return None
    m = {"type": d[1], "txid": struct.unpack_from("<Q", d, 5)[0]}
    if m["type"] == PROBE and len(d) >= 24:
        m["round"] = struct.unpack_from("<Q", d, 14)[0]
        m["step"] = d[23]
    return m


class Side:
    def __init__(self, cfg):
        self.c = cfg
        self.peer = bytes.fromhex(cfg["peer_pub"])
        self.handle = tuple(cfg["handle"])
        self.cand = tuple(cfg["cand"])
        self.wg = nl.WG()
        self.nft = nl.NftSet(1, "wgmesh", "pinned")
        self.sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        self.sock.bind((cfg["my_app6"], INBAND))
        self.sock.setblocking(False)
        self.dst = (cfg["peer_app6"], INBAND)
        self.round = 1
        self.pinned = False
        self.pin_until = None
        self.direct = False
        self.sent_commit = False
        self.skip = False
        self.my_txids = set()
        self.ev = []
        self.later = []  # (time, action)
        self.t0 = cfg["T"]

    # ------------------------------------------------------------ primitives
    def e(self, what, **kw):
        self.ev.append((round(time.time() - self.t0, 5), what, kw))

    def pin(self):
        if self.c["pin"]:
            self.nft.pin([self.c["peer_tr"]], 2000)
        new = not self.pinned
        self.pinned = True
        self.e("pin", new=new)
        return new

    def unpin(self):
        if self.c["pin"]:
            self.nft.unpin([self.c["peer_tr"]])
        self.pinned = False
        self.pin_until = None
        self.e("unpin")

    def endpoint(self):
        p = self.wg.dump()["peers"].get(self.peer, {})
        return p.get("endpoint"), p.get("tx", 0)

    def setep(self, ep):
        self.wg.set_endpoint(self.peer, ep)
        self.e("SetEndpoint", ep=ep)

    def setep_if(self, expect, ep):
        cur, _ = self.endpoint()
        if cur == expect:
            self.wg.set_endpoint(self.peer, ep)
            self.e("SetEndpointIf wrote", ep=ep)
            return ep
        self.e("SetEndpointIf kept", ep=cur, expected=expect)
        return cur

    def send(self, mtype, txid, rnd=None, step=None):
        try:
            self.sock.sendto(enc(mtype, txid, rnd, step), self.dst)
        except OSError as ex:
            self.e("send error", err=repr(ex))
        self.e({PROBE: "send Probe", COMMIT: "send Commit", COMMITACK: "send CommitAck",
                PROBEACK: "send ProbeAck"}[mtype], txid=txid, step=step)

    # ------------------------------------------------------------ handlers
    def poll(self):
        while True:
            try:
                d, src = self.sock.recvfrom(2048)
            except BlockingIOError:
                return
            m = dec(d)
            if m is None:
                continue
            self.handle_msg(m)

    def handle_msg(self, m):
        t = m["type"]
        if t == PROBE:
            self.e("recv Probe", txid=m["txid"], step=m.get("step"))
            if m.get("step", 0) == 0:
                self.send(PROBEACK, m["txid"])
                return
            if m.get("round") != self.round or self.skip:
                return
            new = self.pin()
            self.pin_until = time.time() + self.c["t_pin"]
            if new:
                time.sleep(PIN_SETTLE)
            ep = self.setep_if(self.handle, self.cand)
            if ep == self.handle:
                self.unpin()
                return
            self.send(COMMIT, m["txid"])
            self.sent_commit = True
        elif t == COMMIT:
            self.e("recv Commit", txid=m["txid"])
            if m["txid"] not in self.my_txids:
                return
            new = self.pin()
            self.pin_until = time.time() + self.c["t_pin"]
            if new:
                time.sleep(PIN_SETTLE)
            self.setep_if(self.handle, self.cand)
            self.direct = True
            self.e("Direct (committed)")
            self.send(COMMITACK, m["txid"])
        elif t == COMMITACK:
            self.e("recv CommitAck", txid=m["txid"])
            if self.pinned and not self.direct:
                self.direct = True
                self.e("Direct (CommitAck)")
        elif t == PROBEACK:
            self.e("recv ProbeAck", txid=m["txid"])

    def check_pin_expiry(self):
        if self.pin_until is not None and time.time() >= self.pin_until:
            self.unpin()
            if not self.direct:
                self.setep(self.handle)
                self.send(PROBE, random.getrandbits(64), 0, 0)
                self.later.append((time.time() + self.c["t_pin"], "probe0"))
                self.skip = True
                self.e("fallback: pin ended without CommitAck")

    def attempt(self, k):
        if self.direct or self.skip or (self.sent_commit and self.pinned):
            self.e("attempt skipped", k=k)
            return
        self.e("attempt", k=k)
        if self.pin():
            time.sleep(PIN_SETTLE)
        _, tx0 = self.endpoint()
        self.setep(self.cand)
        txid = random.getrandbits(64)
        self.my_txids.add(txid)
        self.send(PROBE, txid, self.round, 1)
        start = time.time()
        while True:
            time.sleep(HOLD_TICK)
            self.poll()
            if self.direct:
                break
            _, tx = self.endpoint()
            el = time.time() - start
            if (tx > tx0 and el >= HOLD_MIN) or el >= HOLD_MAX:
                break
        self.e("hold end", ms=round((time.time() - start) * 1e3, 2))
        if self.direct:
            return
        if self.sent_commit:
            self.e("stop: Commit sent, pin runs for T_PIN")
            return
        self.unpin()
        self.setep_if(self.cand, self.handle)

    def run(self):
        c = self.c
        attempts = sorted(c["T"] + a for a in c["attempts"])
        end = c["T"] + c["duration"]
        k = 0
        while True:
            now = time.time()
            if now >= end:
                break
            deadlines = [end]
            if k < len(attempts):
                deadlines.append(attempts[k])
            if self.pin_until:
                deadlines.append(self.pin_until)
            deadlines += [x for x, _ in self.later]
            wait = max(0.0, min(deadlines) - now)
            r, _, _ = select.select([self.sock], [], [], min(wait, 0.05))
            if r:
                self.poll()
            now = time.time()
            if k < len(attempts) and now >= attempts[k]:
                self.attempt(k)
                k += 1
            self.check_pin_expiry()
            for item in list(self.later):
                if now >= item[0]:
                    self.later.remove(item)
                    self.send(PROBE, random.getrandbits(64), 0, 0)


def logger(cfg, side, stop, out):
    w = nl.WG()
    peer = bytes.fromhex(cfg["peer_pub"])
    nxt = time.time()
    while not stop:
        p = w.dump()["peers"].get(peer, {})
        out.append((round(time.time() - cfg["T"], 4), p.get("endpoint"), p.get("tx"), p.get("rx"), side.pinned))
        nxt += 0.010
        time.sleep(max(0, nxt - time.time()))


def main():
    cfg = json.load(open(sys.argv[1]))
    side = Side(cfg)
    stop, log = [], []
    th = threading.Thread(target=logger, args=(cfg, side, stop, log), daemon=True)
    th.start()
    err = None
    try:
        side.run()
    except Exception as ex:  # keep the log of a failed run
        err = repr(ex)
        side.e("driver error", err=err)
    stop.append(1)
    th.join()
    ep, _ = side.endpoint()
    json.dump({"me": cfg["me"], "events": side.ev, "log": log, "final_endpoint": ep, "direct": side.direct,
               "pinned_at_end": side.pinned, "error": err}, open(cfg["out"], "w"), default=str)


if __name__ == "__main__":
    main()
