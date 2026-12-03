"""Statistics for the external-agent study, exactly as PROTOCOL.md fixes them.

For every defender x attacker x verifier mode, compared with `none` on the
same seeds:
  - mean paired difference, with a 95% bootstrap interval (10,000 resamples)
  - Wilcoxon signed-rank p-value, Holm-corrected across all comparisons of
    that mode
for the score, C_sec (attacker damage) and C_col (self-inflicted damage).
Positive difference = better with the verifier (all three are rewards, so
closer to zero is better).

    python -m cage4.external.analyze cage4/external/results/*/games.json --out cage4/external/results/summary
"""

import argparse
import json
import os
from collections import defaultdict

import numpy as np
from scipy.stats import wilcoxon

ATTACKER_GROUP = {"fsr": "fsr", "provocateur": "provocateur"}   # everything else is one of the 11 'multi' variants
MEASURES = ("score", "C_sec", "C_col")


def load(paths):
    rows = []
    for p in paths:
        rows += [r for r in json.load(open(p)) if "crash" not in r]
    return rows


def paired(rows):
    """{(defender, attacker group, mode): {(red, seed): row}}"""
    out = defaultdict(dict)
    for r in rows:
        out[(r["defender"], ATTACKER_GROUP.get(r["red"], "multi"), r["mode"])][(r["red"], r["seed"])] = r
    return out


def boot_ci(d, rng, n=10000):
    idx = rng.integers(0, len(d), size=(n, len(d)))
    means = d[idx].mean(axis=1)
    return np.percentile(means, [2.5, 97.5])


def holm(ps):
    order = np.argsort(ps)
    adj, running = np.empty(len(ps)), 0.0
    for k, i in enumerate(order):
        running = max(running, (len(ps) - k) * ps[i])
        adj[i] = min(1.0, running)
    return adj


def analyse(rows):
    rng = np.random.default_rng(0)
    g = paired(rows)
    results = []
    for (d, att, mode), games in g.items():
        if mode == "none" or (d, att, "none") not in g:
            continue
        base = g[(d, att, "none")]
        keys = sorted(set(games) & set(base))
        if len(keys) < 5:
            continue
        res = {"defender": d, "attacker": att, "mode": mode, "n": len(keys)}
        for m in MEASURES:
            a = np.array([games[k][m] for k in keys])
            b = np.array([base[k][m] for k in keys])
            diff = a - b
            lo, hi = boot_ci(diff, rng)
            p = 1.0 if np.allclose(diff, 0) else wilcoxon(diff).pvalue
            res[m] = {"none": b.mean(), "with": a.mean(), "diff": diff.mean(), "ci": [lo, hi], "p": p,
                      "better_in": int((diff > 0).sum()), "worse_in": int((diff < 0).sum())}
        results.append(res)
    # Holm correction across all comparisons of the same mode and measure
    for mode in {r["mode"] for r in results}:
        for m in MEASURES:
            rs = [r for r in results if r["mode"] == mode]
            for r, pa in zip(rs, holm(np.array([r[m]["p"] for r in rs]))):
                r[m]["p_holm"] = pa
    return sorted(results, key=lambda r: (r["attacker"], r["defender"], r["mode"]))


def verdict(x):
    lo, hi = x["ci"]
    if x["p_holm"] < 0.05 and lo > 0:
        return "better"
    if x["p_holm"] < 0.05 and hi < 0:
        return "WORSE"
    return "no sig. diff"


def table(results, modes):
    lines = [f"{'attacker':12}{'defender':20}{'mode':11}{'n':>4}{'score none':>12}{'score with':>12}"
             f"{'diff [95% CI]':>28}{'p (Holm)':>10}  {'verdict':13}{'C_col diff':>11}{'C_sec diff':>11}"]
    for r in results:
        if r["mode"] not in modes:
            continue
        s = r["score"]
        ci = f"{s['diff']:+.0f} [{s['ci'][0]:+.0f}, {s['ci'][1]:+.0f}]"
        lines.append(f"{r['attacker']:12}{r['defender']:20}{r['mode']:11}{r['n']:4}{s['none']:12.0f}{s['with']:12.0f}"
                     f"{ci:>28}{s['p_holm']:10.3g}  {verdict(s):13}{r['C_col']['diff']:+11.0f}{r['C_sec']['diff']:+11.0f}")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("games", nargs="+")
    ap.add_argument("--out", default=None)
    ap.add_argument("--modes", nargs="+", default=["noblock", "naive", "aware", "calibrated", "oracle"])
    a = ap.parse_args()
    results = analyse(load(a.games))
    txt = table(results, a.modes)
    print(txt)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        json.dump(results, open(os.path.join(a.out, "stats.json"), "w"), indent=1, default=float)
        open(os.path.join(a.out, "stats.txt"), "w").write(txt + "\n")


if __name__ == "__main__":
    main()
