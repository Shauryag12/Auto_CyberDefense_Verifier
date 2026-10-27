"""Learn the calibration curve for the confidence score.

Runs the current verifier on a separate set of training networks (seeds
starting at 1000, so they never overlap with the test networks, which use
seeds 0 and up), records every round where its three pictures disagreed,
and fits an isotonic curve from raw score to "how often acting on the
best guess was right". The curve is saved to data/calibration.json, where
the calibrated verifier picks it up.

Only the realistic and random-loss sweeps are used for training. The
clustered sweep is held back completely, as a check that the curve still
holds on a kind of data loss it never saw.

Usage:  python -m experiment.calibrate [--seeds 8]
"""

import argparse
import json
import os

from experiment.networks import ARCHETYPES
from experiment.run_experiment import (ADVERSARIAL_LEVELS, CALIBRATION_MAP, MONITORING_LEVELS,
                                       run_jobs)
from verifier.calibration import IsotonicCalibrator

TRAIN_SEED_OFFSET = 1000


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=8, help="training networks per point, per type")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    args = parser.parse_args()

    seeds = range(TRAIN_SEED_OFFSET, TRAIN_SEED_OFFSET + args.seeds)
    jobs = []
    for a in ARCHETYPES:
        jobs += [(a, "monitoring", lv, s, ("aware",)) for lv in MONITORING_LEVELS for s in seeds]
        jobs += [(a, "adversarial", lv, s, ("aware",)) for lv in ADVERSARIAL_LEVELS for s in seeds]
    print(f"Calibration training: {len(jobs)} networks (seeds {seeds.start}-{seeds.stop - 1})")
    _, _, pairs = run_jobs(jobs, args.workers, keep_pairs=True)

    data = pairs.get("aware", [])
    cal = IsotonicCalibrator.fit(data)
    CALIBRATION_MAP.parent.mkdir(parents=True, exist_ok=True)
    cal.save(CALIBRATION_MAP)

    hits = sum(h for _, h in data)
    print(f"\n{len(data)} disagreement rounds, best guess right in {hits} "
          f"({100 * hits / max(1, len(data)):.1f}%)")
    print("raw score -> probability the best guess is right")
    for x, y in zip(cal.xs, cal.ys):
        print(f"  {x:5.2f} -> {y:5.2f}")
    print(f"wrote {CALIBRATION_MAP}")
    print(json.dumps({"rounds": len(data), "blocks": len(cal.xs)}))


if __name__ == "__main__":
    main()
