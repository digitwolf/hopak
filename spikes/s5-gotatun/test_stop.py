"""S5 test (6): `stop` returns within 2 s and releases the TUN and the UDP socket, idle and under a UDP flood
in both directions. The harness lingers after the stop, so the checks run against a live process: its own
report (TUN descriptors, UDP sockets, /sys/class/net), and from outside `ip link` in P, the process's
/proc/<pid>/fd and P's UDP socket table.

Usage (through run.sh): ./run.sh test_stop.py [RUNS=3]   -> results/6-stop/summary.json
"""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import rig  # noqa: E402
from rig import HUB4, SPOKE4  # noqa: E402


def outside(r, pid, port):
    link = r.P.sh(f"ip -o link show {rig.TUN} 2>/dev/null || true").strip()
    fds = []
    for fd in os.listdir(f"/proc/{pid}/fd"):
        try:
            fds.append(os.readlink(f"/proc/{pid}/fd/{fd}"))
        except OSError:
            pass
    udp = ""
    for t in ("udp", "udp6"):
        with open(f"/proc/{pid}/net/{t}") as f:
            udp += f.read()
    return {"tun_link_present": bool(link), "tun_fds": sum(x == "/dev/net/tun" for x in fds),
            "port_bound": port is not None and f":{port:04X} " in udp}


def one(mode, run):
    d = rig.out_dir("6-stop")
    r = rig.Rig()
    procs = []
    try:
        s = rig.Spoke(r.P, r.text(), log=f"stop-{mode}-{run}")
        rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=5)
        port = s.status()["local_port"]
        before = outside(r, s.proc.pid, port)
        if mode == "flood":
            procs.append(rig.tool(r.P, "flood.py", "sink", SPOKE4, 7000, os.path.join(d, "p.json")))
            procs.append(rig.tool(r.H, "flood.py", "sink", HUB4, 7001, os.path.join(d, "h.json")))
            procs.append(rig.tool(r.H, "flood.py", "send", SPOKE4, 7000, 0, 1252, "/dev/null"))
            procs.append(rig.tool(r.P, "flood.py", "send", HUB4, 7001, 0, 1252, "/dev/null"))
            time.sleep(2)
        st = s.status()
        ev = s.stop()
        time.sleep(0.2)
        after = outside(r, s.proc.pid, port)
        rig.stop(*procs)
        procs = []
        for f in ("p.json", "h.json"):
            if os.path.exists(os.path.join(d, f)):
                os.remove(os.path.join(d, f))
        rc = s.quit()
        released = ev["released"]
        ok = (ev["ms"] < 2000 and not released["tun_interface_present"] and released["tun_fds"] == 0
              and released["udp_sockets"] == 0 and not after["tun_link_present"] and after["tun_fds"] == 0
              and not after["port_bound"] and rc == 0)
        return {"mode": mode, "run": run, "stop_ms": ev["ms"], "stop_wall_ms": ev["_wall_ms"],
                "rx_bytes_before_stop": st["rx_bytes"], "harness_report": released, "before": before,
                "after": after, "exit_code": rc, "pass": ok}
    finally:
        rig.stop(*procs)
        r.close()


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    rs = []
    for mode in ("idle", "flood"):
        for run in range(runs):
            res = one(mode, run)
            print(res, flush=True)
            rs.append(res)
    rig.save("6-stop", {"pass": all(x["pass"] for x in rs),
                        "stop_ms_max": {m: max(x["stop_ms"] for x in rs if x["mode"] == m) for m in ("idle", "flood")},
                        "runs": rs})


if __name__ == "__main__":
    main()
