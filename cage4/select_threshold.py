"""Pick the calibrated mode's threshold on design games, by a rule fixed
before any held-out run: the threshold with the best average improvement
over the agent alone, every mistake-making agent counted equally.

    python -m cage4.select_threshold cage4/design   # writes cage4/calibration.json
"""
import glob, json, os, sys

d = sys.argv[1]
rows = []
for f in glob.glob(os.path.join(d, "sweep_*", "summary.json")):
    tag = os.path.basename(os.path.dirname(f)).split("_")[-1]
    rows += [dict(r, tag=tag) for r in json.load(open(f))]
none = {r["agent"]: r["score_mean"] for r in rows if r["mode"] == "none"}
cand = {}
for r in rows:
    if r["mode"] == "calibrated":
        # fraction of the agent-alone damage that remains (lower is better)
        cand.setdefault(float(r["tag"]), {})[r["agent"]] = r["score_mean"] / none[r["agent"]]
for t, per in sorted(cand.items()):
    print(f"threshold {t}: damage left " + ", ".join(f"{a} {v:.2f}" for a, v in sorted(per.items()))
          + f"  -> mean {sum(per.values()) / len(per):.3f}")
best = min(cand, key=lambda t: sum(cand[t].values()) / len(cand[t]))
cal = json.load(open(os.path.join(d, f"t{best}.json")))
json.dump(cal, open("cage4/calibration.json", "w"), indent=1, sort_keys=True)
print("chosen threshold:", best)
