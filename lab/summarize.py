"""Summary table of the lab runs (lab/results/runs.json).

    python lab/summarize.py lab/results/runs.json
"""

import json
import sys
from collections import defaultdict

SCENARIOS = ("external", "via_gateway", "insider", "fat_finger")
MODES = ("none", "verifier", "oracle", "never")


def main(path):
    rows = json.load(open(path))
    g = defaultdict(list)
    for r in rows:
        g[(r["scenario"], r["mode"])].append(r)
    print(f"{'scenario':13}{'mode':10}{'runs':>5}{'attacker in':>13}{'legit failed (mean)':>21}"
          f"{'bans run':>10}{'bans refused':>14}")
    for sc in SCENARIOS:
        for m in MODES:
            xs = g[(sc, m)]
            if not xs:
                continue
            n = len(xs)
            print(f"{sc:13}{m:10}{n:5}{sum(x['attacker_got_password'] for x in xs):>9}/{n:<3}"
                  f"{sum(x['legit_failed'] for x in xs) / n:21.1f}"
                  f"{sum(x['bans_applied'] for x in xs):10}{sum(x['bans_refused'] for x in xs):14}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "lab/results/runs.json")
