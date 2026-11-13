"""Do the results depend on how the settings were picked?

Every setting below was chosen by hand. Here each is moved up and down
one at a time, and the main comparison is rerun on the same networks. If
our verifier only won at the settings we happened to choose, it shows up
here.

  coverage_threshold     how well a host must be watched before we stop doubting it
  known_edge_threshold   how much evidence a relationship needs to count as known
  half_life_days         how fast evidence goes stale
  min_confidence_shift   every risk level's required confidence, moved up or down

The uncalibrated verifier ("aware") is used, because the calibration curve
was fitted at the default settings. Its decisions are almost identical.

Usage:  python -m experiment.sensitivity --seeds 10 --out experiment/results_sensitivity
"""

import argparse
import json
import os
from pathlib import Path

from experiment.networks import ARCHETYPES
from experiment.run_experiment import run_jobs, summarize, write_csv

SETTINGS = [
    ("default", {}),
    ("coverage 0.6", {"coverage_threshold": 0.6}),
    ("coverage 0.8", {"coverage_threshold": 0.8}),
    ("known edge 0.6", {"known_edge_threshold": 0.6}),
    ("known edge 0.8", {"known_edge_threshold": 0.8}),
    ("half-life 15 days", {"half_life_days": 15}),
    ("half-life 60 days", {"half_life_days": 60}),
    ("confidence -0.05", {"min_confidence_shift": -0.05}),
    ("confidence +0.05", {"min_confidence_shift": 0.05}),
]
CONDITIONS = [("monitoring", 0.5), ("adversarial", 0.2), ("clustered", 0.2)]
VERIFIERS = ("naive", "cautious", "aware", "morpheus")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--out", default="experiment/results_sensitivity")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    table, all_rows = [], []
    for name, overrides in SETTINGS:
        os.environ["ACDV_OVERRIDES"] = json.dumps(overrides)
        jobs = [(arch, sw, lv, s, VERIFIERS) for arch in ARCHETYPES
                for sw, lv in CONDITIONS for s in range(a.seeds)]
        print(f"{name}: {len(jobs)} networks")
        rows, _ = run_jobs(jobs, a.workers)
        for r in rows:
            r["setting"] = name
        all_rows += rows
        for r in summarize(rows, group_keys=("verifier",)):
            table.append({"setting": name, **r})
    os.environ.pop("ACDV_OVERRIDES", None)

    write_csv(out / "rows.csv", all_rows)
    (out / "summary.json").write_text(json.dumps(table, indent=1))
    lines = [f"{'setting':<20}{'verifier':<10}{'unsafe%':>9}{'needless%':>11}{'acc%':>8}"]
    for t in table:
        lines.append(f"{t['setting']:<20}{t['verifier']:<10}{t['unsafe_mean']:9.2f}"
                     f"{t['needless_mean']:11.2f}{t['accuracy_mean']:8.1f}")
    (out / "sensitivity_table.txt").write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
