"""S5 test (3): the spoke's persistent keepalive, every 25 s, seen from the hub's side. After the handshake
nothing else is sent; a capture in I on the hub's link classifies every WireGuard message by type and size,
and the hub's kernel counters (rx bytes, last handshake) are polled every 0.5 s as corroboration.

Usage (through run.sh): ./run.sh test_keepalive.py [IDLE_SECONDS=210]   -> results/3-keepalive/summary.json
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import rig  # noqa: E402

WG_TYPES = {1: "initiation", 2: "response", 3: "cookie", 4: "data"}


def main():
    idle = float(sys.argv[1]) if len(sys.argv) > 1 else 210
    d = rig.out_dir("3-keepalive")
    r = rig.Rig()
    try:
        s = rig.Spoke(r.P, r.text(), log="keepalive")
        rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=5)
        time.sleep(1)
        cap = os.path.join(d, "ih.pcap")
        sn = rig.tool(None, "sniff.py", "ih", cap)
        t0 = time.time()
        hub = []
        while time.time() - t0 < idle:
            p = r.hub_peer()
            hub.append((round(time.time() - t0, 2), p["rx"], p["tx"], p["handshake"]))
            time.sleep(0.5)
        rig.stop(sn)
        st = s.status()
        s.stop()
        s.quit()
    finally:
        r.close()
    msgs = []
    for t, _d, pkt, _orig in rig.sniff.read(cap):
        info = rig.sniff.ip_info(pkt)
        if not info or info.get("proto") != 17 or 51820 not in (info["sport"], info["dport"]):
            continue
        payload = pkt[info["l4"] + 8:]
        kind = WG_TYPES.get(payload[0], "other") if payload else "empty"
        size = info["len"] - info["l4"] - 8
        if kind == "data" and size == 32:
            kind = "keepalive"
        way = "spoke->hub" if info["dst"] == rig.HUB_EP4 else "hub->spoke"
        msgs.append({"t": round(t - t0, 3), "way": way, "kind": kind, "udp_payload": size})
    spoke_sent = [m for m in msgs if m["way"] == "spoke->hub"]
    ka = [m["t"] for m in spoke_sent if m["kind"] == "keepalive"]
    # The initiator confirms a new session with one keepalive, the first it sends after the response. Any
    # other keepalive is the persistent timer's, and its interval is counted from the previous persistent
    # keepalive (or data packet), not from handshake messages or the confirmation. GotaTun sends the
    # persistent keepalive that falls due on the rekey's tick right after the confirmation.
    intervals, confirmations, last_counted, confirmed = [], [], None, set()
    for m in spoke_sent:
        if m["kind"] == "data":
            last_counted = m["t"]
        if m["kind"] != "keepalive":
            continue
        response = max((x["t"] for x in msgs if x["kind"] == "response" and 0 <= m["t"] - x["t"] < 1),
                       default=None)
        if response is not None and response not in confirmed:
            confirmed.add(response)
            confirmations.append(round(m["t"] - response, 3))
            continue
        if last_counted is not None:
            intervals.append(round(m["t"] - last_counted, 3))
        last_counted = m["t"]
    handshakes = [m["t"] for m in spoke_sent if m["kind"] == "initiation"]
    rx_steps = [(hub[i][0], hub[i][1] - hub[i - 1][1]) for i in range(1, len(hub)) if hub[i][1] != hub[i - 1][1]]
    hs_changes = [hub[i][0] for i in range(1, len(hub)) if hub[i][3] != hub[i - 1][3]]
    ok = len(intervals) >= 3 and all(25.0 <= iv <= 26.0 for iv in intervals)
    res = {"verdict": {"keepalive_every_25s": ok, "intervals_s": intervals},
           "confirmation_keepalives_after_response_s": confirmations, "spoke_initiations_at_s": handshakes,
           "idle_s": idle, "keepalives": len(ka), "messages": msgs,
           "hub_rx_steps": rx_steps, "hub_handshake_changes_at_s": hs_changes,
           "spoke_final": {k: st[k] for k in ("tx_bytes", "rx_bytes", "handshake_age_s")}}
    rig.save("3-keepalive", res)
    print({k: v for k, v in res.items() if k != "messages"}, flush=True)


if __name__ == "__main__":
    main()
