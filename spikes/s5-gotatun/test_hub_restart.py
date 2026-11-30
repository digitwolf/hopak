"""S5 test (5): the hub restarts. `wgm-gw0` is deleted and created again at once with the same key, port and
spoke (what a reboot or an agent reinstall does): the hub has lost its session and the spoke's endpoint, the
spoke still holds its session. Recovery is protocol timing, the same for the stock app:

- `traffic`: the spoke sends 10 datagrams a second. Its data goes unanswered, so after KEEPALIVE_TIMEOUT +
  REKEY_TIMEOUT (10 + 5 s) without anything received it starts a new handshake. Expected: about 15 s.
- `idle`: only the hub sends (10 a second, all refused: the hub has no endpoint for the spoke). The spoke
  sends nothing but keepalives, which arm neither that timer nor REKEY_AFTER_TIME (GotaTun applies it "on
  send" only after a data packet, `noise/timers.rs`). What starts the new handshake is the rule "on
  receive": REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT (180 - 10 - 5 = 165 s) of session age, if
  the phone had received data in the session, as here before the restart. A phone that had received
  nothing would wait for its session to expire, at its first keepalive after 180 s, about 200 s. The pass
  bound is 180 s of session age.

Usage (through run.sh): ./run.sh test_hub_restart.py [traffic|idle] [RUNS]   -> results/5-hub-restart/
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import rig  # noqa: E402
from rig import HUB4, SPOKE4  # noqa: E402


def first_after(path, t):
    rx = rig.load(path)["rx"]
    os.remove(path)
    after = [a for _seq, ts, a in rx if ts >= t]
    return round(min(after) - t, 3) if after else None


def one(mode, run):
    d = rig.out_dir("5-hub-restart")
    window = 40 if mode == "traffic" else 200
    r = rig.Rig()
    procs = []
    try:
        s = rig.Spoke(r.P, r.text(), log=f"hub-restart-{mode}-{run}")
        first, _ = rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=5)
        p_sink, h_sink = os.path.join(d, f"p-sink-{mode}-{run}.json"), os.path.join(d, f"h-sink-{mode}-{run}.json")
        procs.append(rig.tool(r.P, "traffic.py", "udpsink", SPOKE4, 6000, p_sink))
        procs.append(rig.tool(r.H, "traffic.py", "udpsend", SPOKE4, 6000, 10, 64, "/dev/null"))
        if mode == "traffic":
            procs.append(rig.tool(r.H, "traffic.py", "udpsink", HUB4, 6001, h_sink))
            procs.append(rig.tool(r.P, "traffic.py", "udpsend", HUB4, 6001, 10, 64, "/dev/null"))
        time.sleep(3)
        age_at_restart = time.time() - first["handshake"]
        r.hub_down()
        r.hub_up()
        t_up = time.time()
        peer, hs_s = rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=window, every=0.05)
        time.sleep(2)
        st = s.status()
        rig.stop(*procs)
        procs = []
        res = {"mode": mode, "run": run, "session_age_at_restart_s": round(age_at_restart, 2),
               "new_handshake_after_restart_s": hs_s and round(peer["handshake"] - t_up, 3),
               "new_handshake_session_age_s": hs_s and round(peer["handshake"] - first["handshake"], 3),
               "hub_endpoint_after": peer and peer["endpoint"],
               "h_to_p_first_after_restart_s": first_after(p_sink, t_up),
               "spoke_state_after": st["state"], "spoke_handshake_age_after": st["handshake_age_s"]}
        if mode == "traffic":
            res["p_to_h_first_after_restart_s"] = first_after(h_sink, t_up)
            res["pass"] = res["new_handshake_after_restart_s"] is not None and \
                res["new_handshake_after_restart_s"] <= 20 and res["h_to_p_first_after_restart_s"] is not None
        else:
            res["pass"] = res["new_handshake_session_age_s"] is not None and \
                res["new_handshake_session_age_s"] <= 180 and res["h_to_p_first_after_restart_s"] is not None
        s.stop()
        s.quit()
        return res
    finally:
        rig.stop(*procs)
        r.close()


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else "traffic"
    runs = int(sys.argv[2]) if len(sys.argv) > 2 else (3 if mode == "traffic" else 1)
    rs = []
    for run in range(runs):
        res = one(mode, run)
        print(res, flush=True)
        rs.append(res)
    path = os.path.join(rig.out_dir("5-hub-restart"), f"summary-{mode}.json")
    import json
    with open(path, "w") as f:
        json.dump({"pass": all(x["pass"] for x in rs), "runs": rs}, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
