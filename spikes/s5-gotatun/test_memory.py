"""S5 test (7): memory of the spoke engine, DESIGN.md 11.2 load (a). The harness counts the heap with a global
allocator wrapped around the system one and reads VmRSS, VmHWM and RssAnon from /proc/self/status.

With `--pump` the harness puts a datagram socket pair between the TUN and the engine (as an iOS utun is a
datagram socket that pushes back), so the rig can stall the system side: `stall 2000 out` stops taking
decrypted packets for 2 s, the pair fills, and the engine's writes would block, so it drops them.

Each run: idle (5 s after the handshake); then for 10 s UDP floods of 1280-byte packets both ways (as fast
as one Python sender each can go), with the IP sink stalled for 2 s at t = 3 s; status and mem every 100 ms
throughout; peak = the allocator's high-water mark since the load began; retained = live heap 5 s after
the load, before any suspend; then a reference after sleep and wake, with the time from the wake to the
new handshake.

Around the stall the sinks record the exact time of every arrival, and the harness reports the wall-clock
times at which its pump stopped and started again: "during" counts arrivals between the two, "resumed" is
the first arrival after the restart minus the restart. Drops are read per socket from /proc/<pid>/net/udp
and udp6 (the engine's socket and each sink's), not from the namespace-wide RcvbufErrors.

Kinds (table KINDS): `stall-in` is load (a) as DESIGN.md 11.2 words it, one saturating flow towards the
phone with the IP sink stalled; `stall` floods both ways; `stall-suspend` is `stall-in` plus `sleep` at
t = 4 s in the middle of the stall and `wake` right after; `direct`, `in-only`, `out-only` run without the
pump and the stall (the TUN never pushes back) to attribute the peak; the `-small` kinds send 100-byte
datagrams instead of 1252 (is the cost packets times buffers, or bytes?); `paced` is 20,000 packets/s each
way, a load the engine carries. Run only when named: `stall-in-heavy` is `stall-in` with three senders
towards the phone, so that the offered load is clearly above what the engine delivers.

Usage (through run.sh): ./run.sh test_memory.py [RUNS=3]   -> results/7-memory/summary.json (KINDS)
                        ./run.sh test_memory.py 3 stall-in-heavy   -> results/7-memory/summary-stall-in-heavy.json
                        S5_HARNESS=PATH ./run.sh test_memory.py ...   runs another build of the harness
"""
import os
import signal
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import rig  # noqa: E402
from rig import HUB4, SPOKE4, mib  # noqa: E402

LOAD_S, STALL_AT, STALL_MS = 10.0, 3.0, 2000
GATES = {"idle": 8 * 2**20, "peak": 32 * 2**20, "retained": 20 * 2**20}


# kind: (pump and stall, H->P packets/s, P->H packets/s, datagram size); rate 0 = as fast as one Python
# sender goes, None = no flood that way. `stall-in` is DESIGN.md 11.2 load (a) as written: one saturating flow
# (towards the phone) with the IP sink stalled.
KINDS = {"stall-in": (True, 0, None, 1252), "stall": (True, 0, 0, 1252), "stall-suspend": (True, 0, None, 1252),
         "direct": (False, 0, 0, 1252), "in-only": (False, 0, None, 1252), "out-only": (False, None, 0, 1252),
         "direct-small": (False, 0, 0, 100), "out-only-small": (False, None, 0, 100),
         "paced": (False, 20000, 20000, 1252)}
# Run only when named on the command line.
EXTRA_KINDS = {
    # load (a) clearly over capacity: three senders towards the phone instead of one
    "stall-in-heavy": (True, 0, None, 1252)}
SENDERS_IN = {"stall-in-heavy": 3}
REPEATED = ("stall-in", "stall", "stall-suspend", "stall-in-heavy", "out-only")
SINK_PORTS = {"p_sink": 7000, "h_sink": 7001}
HARNESS = os.environ.get("S5_HARNESS", rig.BIN)
# What the summary says about the build: its folder's name only, never a path (no home directory in files).
HARNESS_LABEL = "ios/spoke-engine release build" if HARNESS == rig.BIN else \
    os.environ.get("S5_HARNESS_LABEL", os.path.basename(os.path.dirname(HARNESS)))


def wait_handshake(s, timeout=6.0, every=0.01):
    """Polls the status until the engine has a session; returns the time it took in ms, or None."""
    t = time.time()
    st = s.wait(lambda x: x["state"] == "running" and x["handshake_age_s"] is not None, timeout=timeout,
                every=every)
    return None if st is None else round((time.time() - t) * 1000)


def one(kind, run):
    d = rig.out_dir("7-memory")
    pump, rate_in, rate_out, size = {**KINDS, **EXTRA_KINDS}[kind]
    r = rig.Rig()
    # Every tool goes in `procs` the moment it starts, so the `finally` stops it whatever fails.
    procs = []
    try:
        s = rig.Spoke(r.P, r.text(), log=f"memory-{kind}-{run}", extra=["--pump"] if pump else [],
                      binary=HARNESS)
        rig.poll(r.hub_peer, lambda p: p and p["handshake"] > 0, timeout=5)
        time.sleep(5)
        idle = s.mem()
        st0 = s.status()
        snmp0 = rig.udp_snmp(s.proc.pid)
        extra = [f"h_send{i}" for i in range(1, SENDERS_IN.get(kind, 1))]
        files = {n: os.path.join(d, f"{n}-{run}.json") for n in ["p_sink", "h_sink", "h_send", "p_send"] + extra}
        sinks = {"p_sink": rig.tool(r.P, "flood.py", "sink", SPOKE4, 7000, files["p_sink"]),
                 "h_sink": rig.tool(r.H, "flood.py", "sink", HUB4, 7001, files["h_sink"])}
        procs += sinks.values()
        engine_port = [st0["local_port"]]
        drops = {"engine": rig.SocketDrops(s.proc.pid, lambda: engine_port[0]),
                 **{n: rig.SocketDrops(p.pid, lambda port=SINK_PORTS[n]: port) for n, p in sinks.items()}}
        s.cmd("mem-reset")
        t0 = time.time()
        flows = [(r.H, SPOKE4, 7000, rate_in, "h_send"), (r.P, HUB4, 7001, rate_out, "p_send")]
        flows += [(r.H, SPOKE4, 7000, rate_in, f) for f in extra]
        senders = []
        for ns, dst, port, rate, f in flows:
            if rate is None:
                with open(files[f], "w") as out:
                    out.write('{"sent": 0, "errors": 0}')
            else:
                senders.append(rig.tool(ns, "flood.py", "send", dst, port, rate, size, files[f]))
                procs.append(senders[-1])
        samples, t_stall, sleep_ms, wake_ms, mid_wake_hs_ms, recording = [], None, None, None, None, False
        while time.time() - t0 < LOAD_S:
            now = time.time() - t0
            if pump and t_stall is None and now >= STALL_AT - 0.2:
                # The sinks note every arrival from just before the stall to well after it.
                for p in sinks.values():
                    p.send_signal(signal.SIGUSR1)
                recording = True
            if pump and t_stall is None and now >= STALL_AT:
                s.cmd(f"stall {STALL_MS} out")
                t_stall = time.time()
            if recording and now >= STALL_AT + STALL_MS / 1000 + 0.5:
                for p in sinks.values():
                    p.send_signal(signal.SIGUSR2)
                recording = False
            if kind == "stall-suspend" and sleep_ms is None and now >= STALL_AT + 1:
                done, _ = s.cmd("sleep")
                sleep_ms = done["ms"]
                done, _ = s.cmd("wake")
                wake_ms = done["ms"]
                mid_wake_hs_ms = wait_handshake(s)
            m = s.mem()
            st = s.status()
            if st["local_port"] is not None:
                engine_port[0] = st["local_port"]
            for x in drops.values():
                x.sample()
            samples.append({"t": round(now, 2), "heap_live": m["heap_live"], "heap_peak": m["heap_peak"],
                            "rss_anon": m["proc"]["rss_anon"], "status_ms": st["_ms"], "state": st["state"],
                            "tun_write_drops": st["drops"]["tun_write"]})
            time.sleep(0.1)
        rig.stop(*senders)
        t_end = time.time()
        loaded = s.mem()
        st1 = s.status()
        for x in drops.values():
            x.sample()
        snmp1 = rig.udp_snmp(s.proc.pid)
        time.sleep(5)
        retained = s.mem()
        s.cmd("sleep")
        s.cmd("wake")
        wake_hs_ms = wait_handshake(s, timeout=10)
        if wake_hs_ms is None:
            raise RuntimeError(f"{kind} run {run}: no handshake within 10 s of the wake after the load")
        time.sleep(2)
        resumed = s.mem()
        rig.stop(*procs)
        procs = []
        unstalled = [x for x in s.lines if x.get("event") == "unstalled"]
        data = {n: rig.load(p) for n, p in files.items()}
        for p in files.values():
            os.remove(p)
        s.stop()
        s.quit()
    finally:
        rig.stop(*procs)
        r.close()

    def rate(sink, a, b):
        bins = {int(k): v for k, v in sink["bins"].items()}
        return sum(v for k, v in bins.items() if a * 100 <= k < b * 100) / max(b - a, 1e-9)

    def stall_window(sink, a, b):
        """Arrivals in [a, b), the first arrival at or after b, and the longest stretch without an arrival
        in [a, b] (its edges count), from the exact arrival times."""
        arr = sink["arrivals"]
        inside = [t for t in arr if a <= t < b]
        after = next((t for t in arr if t >= b), None)
        edges = [a] + inside + [b]
        return {"arrivals_during": len(inside),
                "first_after_ms": None if after is None else round((after - b) * 1000, 2),
                "max_gap_s": round(max(y - x for x, y in zip(edges, edges[1:])), 4),
                "recorded": len(arr)}

    ps, hs = data["p_sink"], data["h_sink"]
    res = {"kind": kind, "run": run,
           "idle": {"heap_live": idle["heap_live"], "rss_anon": idle["proc"]["rss_anon"],
                    "vm_rss": idle["proc"]["vm_rss"], "threads": idle["proc"]["threads"]},
           "peak": {"heap_peak": loaded["heap_peak"], "vm_hwm": loaded["proc"]["vm_hwm"]},
           "retained": {"heap_live": retained["heap_live"], "rss_anon": retained["proc"]["rss_anon"]},
           "after_sleep_wake": {"heap_live": resumed["heap_live"], "rss_anon": resumed["proc"]["rss_anon"]},
           "offered_pps": {"h_to_p": round(sum(v["sent"] for k, v in data.items() if k.startswith("h_send")) / LOAD_S),
                           "p_to_h": round(data["p_send"]["sent"] / LOAD_S)},
           "send_errors": {"h_to_p": data["h_send"]["errors"], "p_to_h": data["p_send"]["errors"]},
           "delivered_pps": {"h_to_p": round(ps["total"] / LOAD_S), "p_to_h": round(hs["total"] / LOAD_S)},
           "engine_drops": {k: st1["drops"][k] - st0["drops"][k] for k in st0["drops"]},
           "engine_errors": {k: st1["errors"][k] - st0["errors"][k] for k in st0["errors"]},
           # Namespace-wide in P: the engine's socket and the phone's sink together.
           "p_kernel_udp_rcvbuf_errors": snmp1["RcvbufErrors"] - snmp0["RcvbufErrors"],
           # Per socket, from the socket tables: what the engine's own socket and each sink dropped.
           "socket_drops": {"engine": drops["engine"].total(), "p_sink": drops["p_sink"].total(),
                            "h_sink": drops["h_sink"].total()},
           "status_ms_max": max(x["status_ms"] for x in samples),
           "status_ms_max_during_stall": max((x["status_ms"] for x in samples
                                              if t_stall and t_stall - t0 <= x["t"] <= t_stall - t0 + 2.5),
                                             default=None),
           "sleep_mid_stall_ms": sleep_ms, "wake_ms": wake_ms,
           "mid_stall_wake_to_handshake_ms": mid_wake_hs_ms, "wake_after_load_to_handshake_ms": wake_hs_ms,
           "samples": samples}
    if t_stall:
        ev = unstalled[0] if unstalled else {}
        a, b = ev.get("stalled_at"), ev.get("unstalled_at")
        res["stall"] = {"at_s": round(t_stall - t0, 3), "lasted_ms": ev.get("ms"),
                        "h_to_p": stall_window(ps, a, b) if a else None,
                        "p_to_h": stall_window(hs, a, b) if a else None,
                        "h_to_p_pps_after": round(rate(ps, b + 0.5, t_end - 0.5)) if b else None}
    st_ = res.get("stall") or {}
    res["pass"] = {"idle": idle["heap_live"] <= GATES["idle"], "peak": loaded["heap_peak"] < GATES["peak"],
                   "retained": retained["heap_live"] < GATES["retained"],
                   "drops_seen": (res["engine_drops"]["tun_write"] > 0) if pump else None,
                   "no_stall": res["status_ms_max"] <= 250 and (not pump or (
                       st_.get("h_to_p") is not None and
                       (rate_out is None or st_["p_to_h"]["max_gap_s"] <= 0.1) and
                       st_["h_to_p"]["first_after_ms"] is not None and
                       st_["h_to_p"]["first_after_ms"] <= 1000))}
    return res


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    kinds = sys.argv[2].split(",") if len(sys.argv) > 2 else list(KINDS)
    rs = []
    for kind in kinds:
        for run in range(runs if kind in REPEATED else 1):
            res = one(kind, run)
            print({k: v for k, v in res.items() if k != "samples"}, flush=True)
            rs.append(res)
    worst = {"idle_heap_mib": mib(max(x["idle"]["heap_live"] for x in rs)),
             "peak_heap_mib": mib(max(x["peak"]["heap_peak"] for x in rs)),
             "retained_heap_mib": mib(max(x["retained"]["heap_live"] for x in rs)),
             "after_sleep_wake_heap_mib": mib(max(x["after_sleep_wake"]["heap_live"] for x in rs)),
             "idle_rss_anon_mib": mib(max(x["idle"]["rss_anon"] for x in rs)),
             "peak_vm_hwm_mib": mib(max(x["peak"]["vm_hwm"] for x in rs)),
             "retained_rss_anon_mib": mib(max(x["retained"]["rss_anon"] for x in rs))}
    # The gates are judged on the live heap; how the same runs fare by RSS, with the same denominator.
    rss = {"runs": len(rs),
           "vm_hwm_at_or_over_peak_gate": sum(x["peak"]["vm_hwm"] >= GATES["peak"] for x in rs),
           "rss_anon_retained_at_or_over_retained_gate": sum(x["retained"]["rss_anon"] >= GATES["retained"]
                                                             for x in rs)}
    name = "summary.json" if len(sys.argv) <= 2 else f"summary-{'-'.join(kinds)}.json"
    rig.save("7-memory", name=name, data={"gates_bytes": GATES, "gates_metric": "live heap (counting allocator)",
                                          "harness": HARNESS_LABEL, "worst": worst,
                                          "rss_against_gates": rss, "runs": rs,
                                          "pass": all(all(v in (True, None) for v in x["pass"].values())
                                                      for x in rs)})
    print(worst, rss, flush=True)


if __name__ == "__main__":
    main()
