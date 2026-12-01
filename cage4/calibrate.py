"""Build the calibration table for the `calibrated` CAGE 4 mode.

Input: evidence logs from `run_cage4 --modes collect` on DESIGN games
(seeds 2000+). Every proposed Restore was logged with what the verifier
knew at that moment (BeliefMap4.evidence) and whether the attacker was
really on the host. Held-out evaluation uses seeds 3000+, which this
script never sees.

Each agent counts equally: the PPO agent proposes about five times as
many Restores as the others, and without weighting the table would mostly
describe its habits.

    python -m cage4.calibrate cage4/design/rule cage4/design/ppo --out cage4/calibration.json
"""

import argparse
import json
import os
from collections import defaultdict

from cage4.verifier_cage4 import coarse


def load(dirs):
    per_agent, scans = defaultdict(list), defaultdict(list)
    for d in dirs:
        for key, eps in json.load(open(os.path.join(d, "evidence_log.json"))).items():
            agent = key.split("|")[0]
            for log, sc in eps:
                per_agent[agent] += log
                scans[agent] += sc
    return per_agent, scans


def build(per_agent):
    total = sum(len(v) for v in per_agent.values())
    table = defaultdict(lambda: [0.0, 0.0])
    for agent, rows in per_agent.items():
        w = total / (len(per_agent) * len(rows)) if rows else 0
        for ev, needed in rows:
            for k in (ev, coarse(ev), "all"):
                table[k][0] += w * needed
                table[k][1] += w
    return {k: [round(h, 2), round(n, 2)] for k, (h, n) in table.items()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+")
    ap.add_argument("--out", default="cage4/calibration.json")
    ap.add_argument("--threshold", type=float, default=0.5)
    a = ap.parse_args()
    per_agent, scans = load(a.dirs)
    table = build(per_agent)
    recall = {ag: [sum(f for r, f in s if r), sum(r for r, f in s)] for ag, s in scans.items()}
    json.dump({"threshold": a.threshold, "table": table, "analyse_recall": recall,
               "proposals": {ag: len(v) for ag, v in per_agent.items()}},
              open(a.out, "w"), indent=1, sort_keys=True)
    print("proposed restores per agent:", {ag: len(v) for ag, v in per_agent.items()})
    for ag, (f, n) in recall.items():
        print(f"Analyse on a host the attacker was on: {ag:7} found it {f}/{n}"
              f" = {f / max(1, n):.0%}")
    print(f"\n{'evidence (coarse)':32}{'P(attacker)':>12}{'weight':>9}")
    for k, (h, n) in sorted(table.items(), key=lambda kv: -kv[1][1]):
        if k.count("|") == 2 or k == "all":
            print(f"{k:32}{h / n:12.2f}{n:9.0f}")


if __name__ == "__main__":
    main()
