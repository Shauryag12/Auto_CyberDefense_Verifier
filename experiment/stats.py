"""Are the headline differences real, or could they be luck?

For each claim we compare our verifier with another one on the SAME
networks (paired), so differences between networks cancel out. Two numbers
per comparison:

  95% CI     bootstrap confidence interval for the average difference,
             resampling whole networks (10,000 resamples)
  p (sign)   exact two-sided sign test: across networks where the two
             verifiers differ at all, how surprising is the split between
             "ours better" and "theirs better" if neither were really better

The sign test makes no assumption about how the differences are
distributed, which matters here: most networks show no difference at all
and a few show large ones. Standard library only.

Usage:  python -m experiment.stats --rows experiment/results_baselines/rows.csv
"""

import argparse
import csv
import json
import random
from math import comb
from pathlib import Path

OURS = "aware_cal"
OTHERS = ("naive", "cautious", "morpheus", "cipher", "voscus", "unity")
CONDITIONS = (("monitoring", 0.4), ("monitoring", 0.6), ("adversarial", 0.2),
              ("adversarial", 0.4), ("clustered", 0.2), ("clustered", 0.4))
METRICS = ("unsafe_rate", "needless_rate", "accuracy")


def sign_test(diffs):
    pos = sum(d > 0 for d in diffs)
    neg = sum(d < 0 for d in diffs)
    n = pos + neg
    if n == 0:
        return 1.0
    tail = sum(comb(n, k) for k in range(0, min(pos, neg) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def bootstrap_ci(diffs, rng, reps=10_000):
    n = len(diffs)
    means = sorted(sum(rng.choice(diffs) for _ in range(n)) / n for _ in range(reps))
    return means[int(0.025 * reps)], means[int(0.975 * reps) - 1]


def compare(rows, sweep, level, other, metric, rng):
    by = {}
    for r in rows:
        if r["sweep"] == sweep and abs(float(r["level"]) - level) < 1e-9:
            by.setdefault((r["archetype"], r["seed"]), {})[r["verifier"]] = float(r[metric])
    diffs = [v[OURS] - v[other] for v in by.values() if OURS in v and other in v]
    if not diffs:
        return None
    lo, hi = bootstrap_ci(diffs, rng)
    return {"sweep": sweep, "level": level, "other": other, "metric": metric,
            "networks": len(diffs), "mean_diff": sum(diffs) / len(diffs),
            "ci_low": lo, "ci_high": hi, "p_sign": sign_test(diffs),
            "ours_better": sum((d < 0) if metric != "accuracy" else (d > 0) for d in diffs),
            "theirs_better": sum((d > 0) if metric != "accuracy" else (d < 0) for d in diffs)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", default="experiment/results_baselines/rows.csv")
    ap.add_argument("--out", default=None, help="folder for stats.json / stats_table.txt")
    a = ap.parse_args()
    rows = list(csv.DictReader(open(a.rows)))
    rng = random.Random(0)
    out = Path(a.out or Path(a.rows).parent)

    results, lines = [], []
    lines.append("Ours minus other, per network (negative = ours lower). Unsafe and needless in")
    lines.append("percentage points, accuracy in points. 95% bootstrap CI; exact sign test.\n")
    for sweep, level in CONDITIONS:
        lines.append(f"=== {sweep} {level} ===")
        lines.append(f"{'vs':<10}{'metric':<15}{'diff':>7}  {'95% CI':<18}{'ours/theirs better':>20}{'p':>11}")
        for other in OTHERS:
            for metric in METRICS:
                r = compare(rows, sweep, level, other, metric, rng)
                if not r:
                    continue
                results.append(r)
                lines.append(f"{other:<10}{metric:<15}{r['mean_diff']:7.2f}  "
                             f"[{r['ci_low']:6.2f}, {r['ci_high']:6.2f}]  "
                             f"{r['ours_better']:>9} / {r['theirs_better']:<8}{r['p_sign']:11.2g}")
        lines.append("")
    (out / "stats.json").write_text(json.dumps(results, indent=1))
    (out / "stats_table.txt").write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
