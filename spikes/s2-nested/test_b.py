"""S2 (b): the upgrade exchange of DESIGN.md section 6.4 under load, in three namespaces (A, relay R, B).

./run.sh test_b.py [shaping ...] [--loads idle,ping10,udpbulk,tcpbulk] [--runs 20] [--kinds upgrade,fallback,oneway,nopin]

Per (shaping, load) one topology; per run both sides start lib/agent.py at the same instant T and run step 1 of
round 1 (attempts at 0, 300, 700, 1100 ms; T_PIN 300 ms), each logging its endpoint for the other every 10 ms.
Kinds:
  upgrade   direct path open both ways; pass = both sides Direct with the direct endpoint at the end
  fallback  direct path dropped both ways (in the 'internet' namespace); pass = both on the relay handle at
            the end and traffic flowing through the relay afterwards
  oneway    direct path B->A dropped, A->B open; pass as fallback
  nopin     as upgrade but the pin is a no-op: what the review predicted
Between runs the harness drops the direct path, writes both relay handles and lets the direct path drain.
Loads: idle; ping10 = sequenced UDP at 10/s each way; udpbulk = 2000 datagrams/s of 1000 bytes each way;
tcpbulk = one TCP connection writing and reading at full speed both ways.
--nat puts A behind a NAT namespace (nftables masquerade); B's candidate for A is then A's reflexive address.
Shaping: unshaped, or netem = 5 ms one-way direct and 25 ms one-way per relay leg.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
from topo import Topo, tool, stop, sh, tr, app4, app6, UNDER, LIB  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results", "b")
os.makedirs(OUT, exist_ok=True)

args = sys.argv[1:]
NAT = "--nat" in args
if NAT:
    args.remove("--nat")
opt = {"--loads": "idle,ping10,udpbulk,tcpbulk", "--runs": "20", "--kinds": "upgrade,fallback,oneway,nopin"}
shapings = []
i = 0
while i < len(args):
    if args[i] in opt:
        opt[args[i]] = args[i + 1]
        i += 2
    else:
        shapings.append(args[i])
        i += 1
shapings = shapings or ["unshaped", "netem"]
RUNS = int(opt["--runs"])
T_PIN = 0.3
DURATION = 2.2
TMP = f"{OUT}/tmp"
RATES = {"ping10": (10, 64), "udpbulk": (2000, 1000)}


def shape(t):
    # one-way: A<->B = 2.5 + 2.5 = 5 ms; A<->R and R<->B = 2.5 + 22.5 = 25 ms
    d = {"A": "2.5ms", "B": "2.5ms", "R": "22.5ms"}
    for n, u in UNDER.items():
        sh(f"tc qdisc add dev {u[4]} root netem delay {d[n]} limit 100000")
        t[n].sh(f"tc qdisc add dev eth0 root netem delay {d[n]} limit 100000")


def harness_table():
    sh("""nft -f - <<'EOF'
table inet harness {
  chain forward { type filter hook forward priority 0; policy accept; }
}
EOF""")


def block(dirs):
    """Drops the direct underlay path in I: dirs is a subset of {'AB', 'BA'}."""
    rules = []
    for d in dirs:
        s, dd = UNDER[d[0]], UNDER[d[1]]
        rules.append(f"add rule inet harness forward ip saddr {s[0]} ip daddr {dd[0]} counter drop")
        rules.append(f"add rule inet harness forward ip6 saddr {s[2]} ip6 daddr {dd[2]} counter drop")
    sh("nft flush chain inet harness forward" + "".join(f"; nft {r}" for r in rules))


def reset(t):
    block({"AB", "BA"})
    for n in ("A", "B"):
        t[n].sh("nft flush set inet wgmesh pinned")
    t.setep("A", "B", t.handle("B"))
    t.setep("B", "A", t.handle("A"))
    time.sleep(0.3)
    eps = (t.endpoint("A", "B"), t.endpoint("B", "A"))
    block(set())
    return eps


def agent_cfg(t, me, peer, T, pin):
    return {"me": me, "peer_pub": t.pub[peer].hex(), "peer_tr": tr(peer), "handle": list(t.handle(peer)),
            "cand": list(t.real(peer)), "my_app6": app6(me), "peer_app6": app6(peer), "T": T,
            "attempts": [0, 0.3, 0.7, 1.1], "t_pin": T_PIN, "pin": pin, "duration": DURATION,
            "out": f"{TMP}-agent-{me}.json"}


def classify(t, ep, peer):
    if ep is None:
        return "none"
    if tuple(ep) == t.handle(peer):
        return "relay"
    if tuple(ep) == t.real(peer):
        return "direct"
    return f"other {ep}"


def transitions(t, log, peer):
    out = []
    last = None
    for ts, ep, tx, rx, pinned in log:
        c = classify(t, ep, peer)
        if c != last:
            out.append((round(ts * 1e3, 1), c))
            last = c
    return out


def one_run(t, kind):
    if kind == "fallback":
        block({"AB", "BA"})
    elif kind == "oneway":
        block({"BA"})
    T = time.time() + 0.35
    procs = []
    for me, peer in (("A", "B"), ("B", "A")):
        cfg = agent_cfg(t, me, peer, T, kind != "nopin")
        path = f"{TMP}-cfg-{me}.json"
        json.dump(cfg, open(path, "w"))
        procs.append(t[me].popen([sys.executable, os.path.join(LIB, "agent.py"), path]))
    for p in procs:
        p.wait(timeout=30)
    ra = json.load(open(f"{TMP}-agent-A.json"))
    rb = json.load(open(f"{TMP}-agent-B.json"))
    time.sleep(0.3)  # traffic after the run, still in the run's state
    after = (classify(t, t.endpoint("A", "B"), "B"), classify(t, t.endpoint("B", "A"), "A"))
    end_a = classify(t, ra["final_endpoint"], "B")
    end_b = classify(t, rb["final_endpoint"], "A")
    if kind in ("upgrade", "nopin"):
        ok = end_a == end_b == "direct" and after == ("direct", "direct") and (kind == "nopin" or ra["direct"] and rb["direct"])
    else:
        ok = end_a == end_b == "relay" and after == ("relay", "relay") and not ra["direct"] and not rb["direct"]

    def first(ev, what):
        for ts, w, kw in ev:
            if w.startswith(what):
                return round(ts * 1e3, 1)
        return None
    run = {"kind": kind, "T": T, "end": T + DURATION, "ok": ok, "end state": (end_a, end_b),
           "0.3 s after": after,
           "A Direct at ms": first(ra["events"], "Direct"), "B Direct at ms": first(rb["events"], "Direct"),
           "A fallback at ms": first(ra["events"], "fallback"), "B fallback at ms": first(rb["events"], "fallback"),
           "A endpoint transitions (ms, class)": transitions(t, ra["log"], "B"),
           "B endpoint transitions (ms, class)": transitions(t, rb["log"], "A"),
           "A events": ra["events"], "B events": rb["events"]}
    run["flaps"] = len(run["A endpoint transitions (ms, class)"]) + len(run["B endpoint transitions (ms, class)"]) - 2
    json.dump({"A": ra["log"], "B": rb["log"]}, open(f"{OUT}/logs/{kind}-{int(T * 1000)}.json", "w"))
    return run


def udp_loss(runs, sent_a, sent_b, rx_at_b, rx_at_a, rate):
    """Per run: datagrams sent in [T - 0.05, end] and never received, per direction, and what was in flight
    through the relay (rate x one-way delay of relayed datagrams just before the run)."""
    def per_dir(sent, rx, run):
        t0, rate_ = sent["t0"], sent["rate"]
        got = {}
        for seq, ts, at in rx:
            got.setdefault(seq, at - ts)
        lo = int((run["T"] - 0.05 - t0) * rate_)
        hi = int((run["end"] - t0) * rate_)
        lost = [s for s in range(max(lo, 0), min(hi, sent["sent"])) if s not in got]
        pre = [got[s] for s in range(max(int((run["T"] - 0.3 - t0) * rate_), 0), max(lo, 0)) if s in got]
        delay = sorted(pre)[len(pre) // 2] if pre else None
        post = [got.get(s) for s in range(min(hi, sent["sent"]), min(hi + int(0.25 * rate_), sent["sent"]))]
        return {"lost": len(lost), "lost seq offsets ms": [round((s / rate_ + t0 - run["T"]) * 1e3, 1) for s in lost][:40],
                "relay one-way ms": round(delay * 1e3, 3) if delay else None,
                "in flight": round(delay * rate_, 2) if delay else None,
                "delivered in the 250 ms after the run": f"{sum(x is not None for x in post)}/{len(post)}"}
    for run in runs:
        run["A->B"] = per_dir(sent_a, rx_at_b, run)
        run["B->A"] = per_dir(sent_b, rx_at_a, run)
        lost = run["A->B"]["lost"] + run["B->A"]["lost"]
        fl = (run["A->B"]["in flight"] or 0) + (run["B->A"]["in flight"] or 0)
        run["loss"] = lost
        run["in flight both ways"] = round(fl, 2)
        run["loss <= 2 x in flight"] = lost <= 2 * fl


def tcp_stall(runs, ja, jb):
    for run in runs:
        for name, j in (("A rx", ja), ("B rx", jb)):
            lo, hi = int(run["T"] * 100), int(run["end"] * 100)
            bins = [j["rx"].get(str(b), 0) for b in range(lo - 50, hi + 30)]
            longest = cur = 0
            for v in bins:
                cur = cur + 1 if v == 0 else 0
                longest = max(longest, cur)
            run[f"{name} longest stall ms"] = longest * 10
            run[f"{name} MB in run window"] = round(sum(bins) / 1e6, 1)


def run_kinds(t, shaping, load, kinds):
    runs = []
    for kind in kinds:
        n = RUNS
        for _ in range(n):
            pre = reset(t)
            time.sleep(0.4)
            r = one_run(t, kind)
            r["before"] = pre
            runs.append(r)
            print(f"  {shaping} {load} {kind}: ok={r['ok']} end={r['end state']} A={r['A endpoint transitions (ms, class)'][:6]}"
                  f" B={r['B endpoint transitions (ms, class)'][:6]}", flush=True)
    return runs


def case(shaping, load, kinds):
    global TMP, OUTNAME
    OUTNAME = f"{'nat-' if NAT else ''}{shaping}-{load}"
    TMP = f"{OUT}/tmp-{shaping}-{load}{'-nat' if NAT else ''}"
    t = Topo(nat_a=NAT)
    t.relay_filter()
    for n in ("A", "B"):
        t.node_filter(n)
    harness_table()
    if shaping == "netem":
        shape(t)
    t["A"].sh(f"ping -c 3 -i 0.2 {app4('B')}")
    t["B"].sh(f"ping -c 3 -i 0.2 {app4('A')}")
    procs = []
    files = {}
    if load in RATES:
        rate, size = RATES[load]
        for me, peer in (("A", "B"), ("B", "A")):
            files[f"rx{me}"] = f"{TMP}-rx{me}.json"
            procs.append(tool(t[me], "traffic.py", "udpsink", app4(me), 9001, files[f"rx{me}"]))
        for me, peer in (("A", "B"), ("B", "A")):
            files[f"tx{me}"] = f"{TMP}-tx{me}.json"
            procs.append(tool(t[me], "traffic.py", "udpsend", app4(peer), 9001, rate, size, files[f"tx{me}"]))
    elif load == "tcpbulk":
        files["B"], files["A"] = f"{TMP}-tcpB.json", f"{TMP}-tcpA.json"
        procs.append(tool(t["B"], "traffic.py", "tcpsink", app4("B"), 5201, files["B"]))
        procs.append(tool(t["A"], "traffic.py", "tcpbulk", app4("B"), 5201, files["A"]))
    time.sleep(0.5)
    try:
        runs = run_kinds(t, shaping, load, kinds)
    finally:
        block(set())
        stop(*procs)
    return finish(t, shaping, load, kinds, runs, files)


def finish(t, shaping, load, kinds, runs, files):
    if load in RATES:
        load_ = {k: json.load(open(v)) for k, v in files.items()}
        udp_loss(runs, load_["txA"], load_["txB"], load_["rxB"]["rx"], load_["rxA"]["rx"], RATES[load][0])
    elif load == "tcpbulk":
        tcp_stall(runs, json.load(open(files["A"])), json.load(open(files["B"])))
    t.close()
    summ = {}
    for kind in kinds:
        rs = [r for r in runs if r["kind"] == kind]
        s = {"runs": len(rs), "pass": sum(r["ok"] for r in rs),
             "mean endpoint flaps per run": round(sum(r["flaps"] for r in rs) / len(rs), 2)}
        if load in RATES:
            s["loss per run (both directions)"] = [r["loss"] for r in rs]
            s["in flight through relay per run (both directions)"] = sorted({r["in flight both ways"] for r in rs})
            s["runs with loss <= 2 x in flight"] = sum(r["loss <= 2 x in flight"] for r in rs)
        if load == "tcpbulk":
            s["longest TCP stall ms (A rx, B rx) max over runs"] = (max(r["A rx longest stall ms"] for r in rs),
                                                                     max(r["B rx longest stall ms"] for r in rs))
        d = [max(x for x in (r["A Direct at ms"], r["B Direct at ms"]) if x is not None)
             for r in rs if r["A Direct at ms"] is not None and r["B Direct at ms"] is not None]
        if d:
            s["both Direct at ms (min/median/max)"] = (min(d), sorted(d)[len(d) // 2], max(d))
        summ[kind] = s
    print(f"== {shaping} {load}: {json.dumps(summ)}", flush=True)
    json.dump({"summary": summ, "runs": runs}, open(f"{OUT}/{OUTNAME}.json", "w"), indent=1, default=str)
    return summ


os.makedirs(f"{OUT}/logs", exist_ok=True)
allsum = {}
for shaping in shapings:
    for load in opt["--loads"].split(","):
        allsum[f"{shaping} {load}"] = case(shaping, load, opt["--kinds"].split(","))
json.dump(allsum, open(f"{OUT}/summary-{'nat-' if NAT else ''}{'-'.join(shapings)}-{opt['--loads'].replace(',', '-')}.json", "w"), indent=1)
