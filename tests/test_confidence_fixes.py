"""The fixes for the blind spot the first experiment found: a well-monitored
host whose map is missing something used to look perfectly trustworthy."""

import copy

from experiment.generate import generate
from experiment.run_experiment import load_setup
from models.knowledge import KnowledgeView
from tools.build_view import build_from_dicts
from verifier.uncertainity import UncertaintyAwareVerifier


def setup(tmp_path, drop=None):
    truth, obs = generate(seed=0, visibility=1.0)
    view = build_from_dicts(truth, obs)
    if drop:
        view = copy.deepcopy(view)
        view["dependencies"] = [d for d in view["dependencies"] if not drop(d)]
    env, policy, path = load_setup(truth, view, tmp_path)
    return env, policy, KnowledgeView.from_file(env, path)


def test_peer_check_notices_a_missing_relationship(tmp_path):
    # web_1 normally needs DNS like every other web server. Remove that one
    # claim from the map and web_1 should look less complete than its peers.
    def drop(d):
        return d["service"] == "web_1" and d.get("needs") == ["dns"]

    env, policy, view = setup(tmp_path, drop)
    assert view.peer_completeness("web_1") < 0.8
    assert view.peer_completeness("web_2") == 1.0


def test_untouched_map_has_no_peer_doubt_on_pools(tmp_path):
    env, policy, view = setup(tmp_path)
    for host in ("web_1", "web_2", "app_1", "app_2"):
        assert view.peer_completeness(host) == 1.0


def test_track_record_starts_neutral_and_drops_with_surprises(tmp_path):
    env, policy, view = setup(tmp_path)
    assert view.track_record() == 1.0
    for _ in range(5):
        view.record_audit(was_trusted=True, found_something=True)
    assert view.track_record() < 0.8
    # Scans of hosts we already doubted don't count: finding something
    # there was expected.
    before = view.track_record()
    view.record_audit(was_trusted=False, found_something=True)
    assert view.track_record() == before


def test_fresh_scan_restores_full_trust(tmp_path):
    def drop(d):
        return d["service"] == "web_1" and d.get("needs") == ["dns"]

    env, policy, view = setup(tmp_path, drop)
    aware = UncertaintyAwareVerifier(env, policy, view, env)
    assert aware.doubtful("web_1")
    view.probe("web_1", env)
    assert not aware.doubtful("web_1")


def test_switches_off_reproduce_the_first_design(tmp_path):
    def drop(d):
        return d["service"] == "web_1" and d.get("needs") == ["dns"]

    env, policy, view = setup(tmp_path, drop)
    v1 = UncertaintyAwareVerifier(env, policy, view, env, peer_check=False,
                                  learn_miss_rate=False, spot_check=False)
    # With the fixes off, trust is plain coverage again.
    assert v1.trust("web_1") == view.host_coverage("web_1")
