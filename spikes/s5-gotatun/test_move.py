"""S5 test (4): the phone changes network at run time. P starts on home Wi-Fi behind NAT N1 (IPv4). A second
link comes up (another NAT'd Wi-Fi N2, or IPv6-only cellular), then the Wi-Fi link is deleted and the rig
does what the extension's NWPathMonitor handler does: `net_changed`, and for cellular also `set_endpoint` to
the hub's IPv6 address (what getaddrinfo gives on an IPv6-only network). Sequenced UDP at 100 Hz over the
tunnel measures the outage per direction; the hub's kernel endpoint is polled back to back (one poll, a
fork and a netlink dump, takes a few ms; the mean period is recorded).

The link is deleted after a random delay of 0 to 250 ms, so that the move falls at a random phase of
GotaTun's 250 ms timer tick: with an idle phone the nudged keepalive leaves at the next tick, and a fixed
schedule would pin that phase and report one point of a 0 to 250 ms range.

The hub's roam is reported as an interval: it happened after the end of the last poll that still saw the old
address (or after the move, if the first poll already saw the new one) and before the end of the first poll
that saw the new one, both counted from the move.

Variants: `wifi` and `cell`, each `idle` (only the hub sends; the spoke's own sends are its keepalives) or
`both` (100 Hz each way), and the control `wifi-idle-nonotify` (no `net_changed`: the hub learns the new
address only from the next keepalive).

Usage (through run.sh): ./run.sh test_move.py [RUNS=5]   -> results/4-move/summary.json
"""
import os
import random
import statistics
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import rig  # noqa: E402
from rig import HUB4, SPOKE4  # noqa: E402

RATE = 100


def outage(path, t_move, window):
    """Recovery after t_move from a traffic.py sink: first arrival of a datagram sent after t_move, the
    largest arrival gap around the move, and datagrams lost from those sent in the window."""
    rx = rig.load(path)["rx"]
    os.remove(path)
    after = [a for seq, ts, a in rx if ts >= t_move]
    first = round(min(after) - t_move, 3) if after else None
    arr = sorted(a for _s, _ts, a in rx if t_move - 1 <= a <= t_move + window)
    gap = max((b - a for a, b in zip(arr, arr[1:])), default=None)
    sent = [seq for seq, ts, a in rx]
    lost = (max(sent) - min(sent) + 1 - len(set(sent))) if sent else None
    return {"first_after_move_s": first, "max_gap_s": gap and round(gap, 3), "lost": lost, "received": len(rx)}


def poll_roam(r, want, t_move, window):
    """Polls the hub's endpoint until it is `want`; returns (roam_min_s, roam_max_s, at_first_poll, polls,
    mean poll period in ms), times from t_move; None for the times if it never roamed."""
    prev_end, polls, t_first = None, 0, time.time()
    while time.time() - t_move < window:
        p = r.hub_peer()
        end = time.time()
        polls += 1
        if p and p["endpoint"] and p["endpoint"][0] == want:
            lo = 0.0 if prev_end is None else prev_end - t_move
            return (round(lo, 4), round(end - t_move, 4), prev_end is None, polls,
                    round((end - t_first) * 1000 / polls, 2))
        prev_end = end
    return None, None, False, polls, round((time.time() - t_first) * 1000 / max(polls, 1), 2)


def one(kind, run):
    net, mode = kind.split("-")[0], kind.split("-")[1]
    notify = not kind.endswith("nonotify")
    window = 30 if not notify else 4
    d = rig.out_dir("4-move")
    r = rig.Rig()
    procs = []
    try:
        s = rig.Spoke(r.P, r.text(), log=f"move-{kind}-{run}")
        rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=5)
        p_sink = os.path.join(d, f"p-sink-{run}.json")
        h_sink = os.path.join(d, f"h-sink-{run}.json")
        procs.append(rig.tool(r.P, "traffic.py", "udpsink", SPOKE4, 6000, p_sink))
        procs.append(rig.tool(r.H, "traffic.py", "udpsend", SPOKE4, 6000, RATE, 64, "/dev/null"))
        if mode == "both":
            procs.append(rig.tool(r.H, "traffic.py", "udpsink", HUB4, 6001, h_sink))
            procs.append(rig.tool(r.P, "traffic.py", "udpsend", HUB4, 6001, RATE, 64, "/dev/null"))
        time.sleep(2)
        before_hub = r.hub_peer()
        before_spoke = s.status()
        if net == "wifi":
            r.add_wifi2()
            want = rig.N2_WAN
        else:
            r.add_cell()
            want = rig.CELL6
        delay = random.uniform(0, 0.25)
        time.sleep(0.5 + delay)
        r.drop_wifi1()
        t_move = time.time()
        if notify:
            s.cmd("net-changed")
            if net == "cell":
                s.cmd(f"endpoint [{rig.HUB_EP6}]:{rig.PORT}")
        t_cmds = time.time() - t_move
        roam_lo, roam_hi, at_first, polls, poll_ms = poll_roam(r, want, t_move, window)
        time.sleep(max(0.0, window - (time.time() - t_move)) if notify else 1.0)
        after_hub = r.hub_peer()
        after_spoke = s.status()
        rig.stop(*procs)
        procs = []
        res = {"kind": kind, "run": run, "random_delay_s": round(delay, 3), "commands_s": round(t_cmds, 4),
               "hub_roamed_s": [roam_lo, roam_hi], "hub_roamed_at_first_poll": at_first,
               "hub_polls": polls, "hub_poll_period_ms": poll_ms, "hub_endpoint_after": after_hub["endpoint"],
               "session_kept": after_hub["handshake"] == before_hub["handshake"],
               "spoke_port_before": before_spoke["local_port"], "spoke_port_after": after_spoke["local_port"],
               "spoke_endpoint_after": after_spoke["endpoint"],
               "spoke_errors_delta": {k: after_spoke["errors"][k] - before_spoke["errors"][k]
                                      for k in after_spoke["errors"]},
               "h_to_p": outage(p_sink, t_move, window)}
        if mode == "both":
            res["p_to_h"] = outage(h_sink, t_move, window)
        s.stop()
        s.quit()
        return res
    finally:
        rig.stop(*procs)
        r.close()


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    kinds = sys.argv[2].split(",") if len(sys.argv) > 2 else ["wifi-idle", "cell-idle", "wifi-both", "cell-both",
                                                               "wifi-idle-nonotify"]
    allruns = []
    summary = {}
    for kind in kinds:
        n = 1 if kind.endswith("nonotify") else runs
        rs = []
        for run in range(n):
            res = one(kind, run)
            print(res, flush=True)
            rs.append(res)
        allruns += rs
        rec = [x["h_to_p"]["first_after_move_s"] for x in rs]
        roam = [x["hub_roamed_s"][1] for x in rs]
        summary[kind] = {"runs": n,
                         "h_to_p_recovery_s": [min(rec), statistics.median(rec), max(rec)] if None not in rec else rec,
                         # upper bounds: the end of the first poll that saw the new address
                         "hub_roam_by_s": [min(roam), statistics.median(roam), max(roam)] if None not in roam
                         else roam,
                         "hub_roamed_at_first_poll": sum(x["hub_roamed_at_first_poll"] for x in rs),
                         "hub_poll_period_ms": [min(x["hub_poll_period_ms"] for x in rs),
                                                max(x["hub_poll_period_ms"] for x in rs)],
                         "session_kept": all(x["session_kept"] for x in rs),
                         "lost_h_to_p_max": max(x["h_to_p"]["lost"] for x in rs)}
        if kind.split("-")[1] == "both":
            pr = [x["p_to_h"]["first_after_move_s"] for x in rs]
            summary[kind]["p_to_h_recovery_s"] = [min(pr), statistics.median(pr), max(pr)] if None not in pr else pr
            summary[kind]["lost_p_to_h_max"] = max(x["p_to_h"]["lost"] for x in rs)
        if not kind.endswith("nonotify"):
            summary[kind]["pass"] = (None not in rec and max(rec) < 1.0 and summary[kind]["session_kept"])
    rig.save("4-move", {"summary": summary, "runs": allruns,
                        "note": "recovery = first arrival of a datagram sent after the old link was deleted; "
                                "[min, median, max]"})
    print(summary, flush=True)


if __name__ == "__main__":
    main()
