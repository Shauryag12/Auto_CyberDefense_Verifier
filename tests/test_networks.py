"""The generated network types have to be valid networks with a live threat,
or the experiment would be measuring nothing."""

import json

import networkx as nx
import pytest

from experiment.networks import ARCHETYPES, build_network
from experiment.run_experiment import candidate_actions, load_setup
from graphs.attack_graph import build_attack_graph
from tools.build_view import build_from_dicts


@pytest.mark.parametrize("archetype", ARCHETYPES)
@pytest.mark.parametrize("seed", [0, 1, 2])
def test_network_is_valid_and_threatened(tmp_path, archetype, seed):
    truth, obs, policy = build_network(archetype, seed, visibility=0.7)
    view = build_from_dicts(truth, obs)
    # load_setup goes through Environment, which rejects unknown host names.
    env, pol, _ = load_setup(truth, view, tmp_path, policy)

    graph = build_attack_graph(env)
    assert nx.has_path(graph, env.attacker_start, env.attack_target)
    assert pol.protected_hosts <= env.host_ids
    assert len(candidate_actions(env)) > 0
    # Every host gets a monitoring profile, or the map builder would crash.
    assert set(obs["hosts"]) == env.host_ids


def test_same_seed_same_network():
    a = build_network("hospital", 7, 0.6)
    b = build_network("hospital", 7, 0.6)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_agentless_devices_stay_hard_to_see():
    # Medical devices and controllers can't run agents, so even with perfect
    # monitoring elsewhere they never reach agent-level coverage.
    for archetype, prefix in (("hospital", "pump_"), ("manufacturing", "plc_")):
        _, obs, _ = build_network(archetype, 3, visibility=1.0)
        covs = [m["coverage"] for h, m in obs["hosts"].items() if h.startswith(prefix)]
        assert covs and max(covs) <= 0.70
