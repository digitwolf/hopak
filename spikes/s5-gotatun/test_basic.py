"""S5 tests (1) and (2): handshake time, pings both ways over the IPv4 and IPv6 app addresses, MTU (1280-byte
packets pass with DF, larger ones are refused with the right error), outer datagram sizes, and 10 s of TCP
bulk in both directions at once over IPv4 and over IPv6.

Usage (through run.sh): ./run.sh test_basic.py [RUNS]   -> results/1-basic/summary.json, results/2-bulk/...
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import rig  # noqa: E402
from rig import HUB4, HUB6, SPOKE4, SPOKE6  # noqa: E402

BULK_S = 10


def handshake_and_pings(r, run):
    s = rig.Spoke(r.P, r.text(), log=f"basic-{run}")
    peer, waited = rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=5, every=0.01)
    hs = round(peer["handshake"] - s.t_spawn, 3) if peer else None
    st = s.wait(lambda st: st["handshake_age_s"] is not None, timeout=3)
    res = {"engine_start_ms": s.started["ms"], "handshake_after_spawn_s": hs,
           "spoke_sees_session": st is not None, "hub_endpoint": peer and peer["endpoint"],
           "spoke_local_port": st and st["local_port"]}
    pings = {}
    for name, ns, dst in (("P->H v4", r.P, HUB4), ("P->H v6", r.P, HUB6),
                          ("H->P v4", r.H, SPOKE4), ("H->P v6", r.H, SPOKE6)):
        ok, text = rig.ping(ns, dst, count=5)
        pings[name] = {"ok": ok, "summary": text.splitlines()[-2:]}
    res["pings"] = pings
    return s, res


def mtu_checks(r):
    """1280-byte packets with DF pass both ways; 1281 with DF is refused at the sender (route MTU 1280); a LAN
    host behind the hub gets ICMP 'fragmentation needed' / 'packet too big' with mtu 1280 from the hub. The
    outer packets are captured in I on the hub's link."""
    cap = os.path.join(rig.out_dir("1-basic"), "outer.pcap")
    sn = rig.tool(None, "sniff.py", "ih", cap)
    out = {}
    for name, ns, dst, size in (("P->H v4 1280 DF", r.P, HUB4, 1252), ("H->P v4 1280 DF", r.H, SPOKE4, 1252),
                                ("P->H v6 1280", r.P, HUB6, 1232), ("H->P v6 1280", r.H, SPOKE6, 1232)):
        ok, text = rig.ping(ns, dst, size=size, count=3)
        out[name] = {"ok": ok, "summary": text.splitlines()[-2:]}
    time.sleep(0.3)
    rig.stop(sn)
    # A local refusal is EMSGSIZE ("Message too long", the route MTU is 1280); the forwarded one is the hub's
    # ICMP, after which L has learnt the path MTU and refuses the second packet locally too.
    for name, ns, dst, size, want in (
            ("P->H v4 1281 DF", r.P, HUB4, 1253, "Message too long"),
            ("H->P v4 1281 DF", r.H, SPOKE4, 1253, "Message too long"),
            ("P->H v6 1281", r.P, HUB6, 1233, "Message too long"),
            ("H->P v6 1281", r.H, SPOKE6, 1233, "Message too long"),
            ("L->P v4 1328 DF (forwarded by H)", r.L, SPOKE4, 1300,
             "From 198.51.100.1 icmp_seq=1 Frag needed and DF set (mtu = 1280)"),
            ("L->P v6 1348 (forwarded by H)", r.L, SPOKE6, 1300, "From 2001:db8:5::1 icmp_seq=1 Packet too big: mtu=1280")):
        ok, text = rig.ping(ns, dst, size=size, count=2, quiet=False)
        lines = sorted({ln.strip() for ln in text.splitlines() if "too" in ln.lower() or ln.startswith("From")})
        out[name] = {"refused_as_expected": not ok and any(want in ln for ln in lines), "lines": lines}
    # Outer sizes: WireGuard data messages between the NAT's public address and the hub.
    sizes = {"v4_outer_max": 0, "udp_payload_max": 0, "fragments": 0, "packets": 0,
             "df_set_spoke_to_hub": 0, "df_set_hub_to_spoke": 0}
    for _t, _d, pkt, _orig in rig.sniff.read(cap):
        info = rig.sniff.ip_info(pkt)
        if not info or info.get("proto") != 17 or 51820 not in (info.get("sport"), info.get("dport")):
            if info and info.get("frag"):
                sizes["fragments"] += 1
            continue
        sizes["packets"] += 1
        sizes["v4_outer_max"] = max(sizes["v4_outer_max"], info["len"])
        sizes["udp_payload_max"] = max(sizes["udp_payload_max"], info["len"] - 28)
        sizes["fragments"] += int(info["frag"])
        way = "spoke_to_hub" if info["dst"] == rig.HUB_EP4 else "hub_to_spoke"
        sizes[f"df_set_{way}"] += int(info.get("df", False))
    out["outer"] = sizes
    return out


def bulk(r, s, fam, run):
    d = rig.out_dir("2-bulk")
    dst = HUB4 if fam == 4 else HUB6
    hub_json, spoke_json = os.path.join(d, f"hub-v{fam}-{run}.json"), os.path.join(d, f"spoke-v{fam}-{run}.json")
    before = s.status()
    sink = rig.tool(r.H, "traffic.py", "tcpsink", dst, 5001, hub_json)
    src = rig.tool(r.P, "traffic.py", "tcpbulk", dst, 5001, spoke_json)
    t_start = time.time()
    time.sleep(BULK_S)
    t_stop = time.time()
    rig.stop(src, sink)
    after = s.status()
    res = {}
    # Gaps are counted over the whole window the flow ran, from its start to the stop, not between the first
    # and the last bin that saw bytes: a connection that died early must show its silence. The first 100 ms
    # are left out for the connection's setup.
    lo, hi = int((t_start + 0.1) * 100), int(t_stop * 100) - 1
    for side, path in (("hub", hub_json), ("spoke", spoke_json)):
        data = rig.load(path)
        os.remove(path)
        rx = {int(k): v for k, v in data["rx"].items()}
        gap = run_ = 0
        for b in range(lo, hi + 1):
            run_ = run_ + 1 if b not in rx else 0
            gap = max(gap, run_)
        active = (max(rx) - min(rx) + 1) / 100 if rx else 0
        res[f"rx_at_{side}"] = {"mbit_s": round(sum(rx.values()) * 8 / (t_stop - t_start) / 1e6, 1),
                                "seconds": active, "max_gap_ms": gap * 10}
    res["engine_drops"] = {k: after["drops"][k] - before["drops"][k] for k in after["drops"]}
    res["engine_errors"] = {k: after["errors"][k] - before["errors"][k] for k in after["errors"]}
    res["no_stall"] = all(v["max_gap_ms"] < 1000 and v["seconds"] >= BULK_S - 0.5 for k, v in res.items()
                          if k.startswith("rx_at_"))
    return res


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    basic, bulks = [], []
    for run in range(runs):
        r = rig.Rig(lan=True)
        try:
            s, res = handshake_and_pings(r, run)
            if run == 0:
                res["mtu"] = mtu_checks(r)
            basic.append(res)
            b = {"v4": bulk(r, s, 4, run), "v6": bulk(r, s, 6, run)}
            bulks.append(b)
            print({"run": run, "handshake_s": res["handshake_after_spawn_s"],
                   "pings_ok": all(p["ok"] for p in res["pings"].values()),
                   "bulk": {f: {k: v for k, v in x.items() if k.startswith("rx_at")} for f, x in b.items()}},
                  flush=True)
            s.stop()
            s.quit()
        finally:
            r.close()
    hs = [b["handshake_after_spawn_s"] for b in basic]
    verdict1 = {"handshake_within_1s": all(h is not None and h < 1.0 for h in hs), "handshake_s": hs,
                "pings_all_ok": all(p["ok"] for b in basic for p in b["pings"].values())}
    rig.save("1-basic", {"verdict": verdict1, "runs": basic})
    rig.save("2-bulk", {"verdict": {"no_stall": all(b[f]["no_stall"] for b in bulks for f in b)},
                        "seconds": BULK_S, "runs": bulks})
    print({"verdict1": verdict1, "mtu": basic[0].get("mtu")}, flush=True)


if __name__ == "__main__":
    main()
