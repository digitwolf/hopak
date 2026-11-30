"""Prints the (b) tables of RESULTS.md from results/b/*.json.  python3 summarize.py"""
import glob, json, os
HERE = os.path.dirname(os.path.abspath(__file__))
def real(c):
    return c == "direct" or c.startswith("other")


def roamed(d, kind):
    if kind not in ("upgrade", "nopin"):
        return "-"
    rs = [r for r in d["runs"] if r["kind"] == kind]
    ok = sum(1 for r in rs if all(map(real, r["end state"])) and all(map(real, r["0.3 s after"]))
             and r["A Direct at ms"] is not None and r["B Direct at ms"] is not None)
    return f"{ok}/{len(rs)}"


print("| case | kind | pass | both Direct at ms (min/med/max) | loss per run, both ways (min/med/max) | in flight via relay, both ways | runs with loss <= 2 x in flight | longest TCP stall ms (A, B) | endpoint changes per run | upgrade pass counting a roamed real address |")
print("|---|---|---|---|---|---|---|---|---|---|")
for f in sorted(glob.glob(f"{HERE}/results/b/*-*.json")):
    name = os.path.basename(f)[:-5]
    if name.startswith(("summary", "tmp")):
        continue
    d = json.load(open(f))
    for kind, s in d["summary"].items():
        loss = s.get("loss per run (both directions)")
        lt = f"{min(loss)}/{sorted(loss)[len(loss)//2]}/{max(loss)}" if loss else "-"
        fl = s.get("in flight through relay per run (both directions)")
        flt = f"{min(fl):.1f} to {max(fl):.1f}" if fl else "-"
        bd = s.get("both Direct at ms (min/median/max)")
        bdt = "/".join(str(x) for x in bd) if bd and kind in ("upgrade", "nopin") else "-"
        st = s.get("longest TCP stall ms (A rx, B rx) max over runs")
        print(f"| {name} | {kind} | {s['pass']}/{s['runs']} | {bdt} | {lt} | {flt} | "
              f"{s.get('runs with loss <= 2 x in flight', '-') if loss else '-'} | {', '.join(map(str, st)) if st else '-'} | {s['mean endpoint flaps per run']} | {roamed(d, kind)} |")
