"""The calibration curve and the clumped map-loss test."""

import random

from experiment.networks import build_network
from experiment.run_experiment import degrade_view_clustered
from tools.build_view import build_from_dicts
from verifier.calibration import IsotonicCalibrator


def test_curve_only_goes_up():
    rng = random.Random(0)
    # Hit rate really rises with the score, plus noise.
    pairs = [(x, int(rng.random() < 0.4 + 0.5 * x)) for x in (rng.random() for _ in range(2000))]
    cal = IsotonicCalibrator.fit(pairs)
    assert cal.ys == sorted(cal.ys)
    assert cal(0.05) < cal(0.95)


def test_tied_scores_are_one_group():
    # 75% right at a single score: the curve must say 0.75 there, not split
    # the misses and hits into a fake low point and a fake high point.
    cal = IsotonicCalibrator.fit([(0.0, 0), (0.0, 1), (0.0, 1), (0.0, 1)] * 20)
    assert abs(cal(0.0) - 0.75) < 1e-9


def test_save_and_load_round_trip(tmp_path):
    cal = IsotonicCalibrator.fit([(x / 100, int(x > 50)) for x in range(100)] * 2)
    cal.save(tmp_path / "c.json")
    again = IsotonicCalibrator.load(tmp_path / "c.json")
    for x in (0.0, 0.3, 0.7, 1.0):
        assert abs(cal(x) - again(x)) < 1e-12


def test_clustered_loss_hits_whole_groups():
    truth, obs, _ = build_network("enterprise", 0, visibility=1.0)
    view = build_from_dicts(truth, obs)
    out = degrade_view_clustered(view, truth, 0.3, random.Random(1))

    def owner(it):
        return it["service"] if "service" in it else it["from"]

    before = view["dependencies"] + view["attack_paths"]
    after = out["dependencies"] + out["attack_paths"]
    assert 0.3 * len(before) <= len(before) - len(after)
    # A host either keeps all its records or loses all of them.
    lost = {owner(it) for it in before} - {owner(it) for it in after}
    assert lost
    assert all(owner(it) not in lost for it in after)
