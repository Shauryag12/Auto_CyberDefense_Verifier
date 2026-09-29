"""Tests for the partial knowledge view and the uncertainty-aware verifier."""

import json

import pytest

from main import build_verifiers
from models.action import Action
from models.verification_result import Decision
from tests.conftest import DATA_DIR

with open(DATA_DIR / "test_cases.json") as f:
    CASES = json.load(f)


# ---------------------------------------------------------------------------
# KnowledgeView
# ---------------------------------------------------------------------------

def test_view_is_missing_the_undocumented_edge(view):
    assert ("payroll_export", "employee_pc") not in view.edges


def test_confidence_decays_with_age(view):
    fresh = view.edge_confidence(("app_server", "database"))      # 2 days old
    stale = view.edge_confidence(("app_server", "auth_server"))   # 60 days old
    assert fresh > 0.8
    assert stale == pytest.approx(0.9 * 0.25)  # two half-lives


def test_known_graph_drops_stale_edges(view, policy):
    known = view.known_graph(policy.known_edge_threshold)
    possible = view.possible_graph()
    assert not known.has_edge("app_server", "auth_server")
    assert possible.has_edge("app_server", "auth_server")


def test_probe_reveals_hidden_edge_and_does_not_mutate_original(view, true_deps):
    working = view.copy()
    added, removed = working.probe("employee_pc", true_deps)

    assert ("payroll_export", "employee_pc") in added
    assert removed == []
    assert working.host_coverage("employee_pc") == 1.0
    assert ("payroll_export", "employee_pc") not in view.edges  # original untouched


def test_probe_removes_edges_that_no_longer_exist(view, true_deps):
    working = view.copy()
    working.edges[("web_server", "database")] = {"confidence": 0.5, "last_seen_days": 90}
    _, removed = working.probe("web_server", true_deps)
    assert ("web_server", "database") in removed


# ---------------------------------------------------------------------------
# Verifier comparison (naive / cautious / aware) against expected outcomes
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def verifiers():
    return build_verifiers()


@pytest.mark.parametrize("name", ["naive", "cautious", "aware"])
@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_expected_decisions(verifiers, case, name):
    result = verifiers[name].verify(Action.from_dict(case["action"]))
    assert result.decision == Decision(case["expected"][name])


def test_aware_never_approves_something_oracle_would_not(verifiers):
    for case in CASES:
        action = Action.from_dict(case["action"])
        truth = verifiers["oracle"].verify(action).decision
        verdict = verifiers["aware"].verify(action).decision
        if verdict == Decision.APPROVE:
            assert truth == Decision.APPROVE, case["name"]


def test_uncertain_round_triggers_rescan_of_low_coverage_host(verifiers):
    result = verifiers["aware"].verify(Action("ISOLATE_HOST", "employee_pc"))

    assert result.rounds[0]["status"].startswith("UNCERTAIN")
    assert result.probes[0]["host"] == "employee_pc"
    assert result.confidence > 0.8


def test_stable_decision_needs_no_rescan(verifiers):
    result = verifiers["aware"].verify(Action("ISOLATE_HOST", "app_server"))
    assert result.probes == []


def test_cautious_never_rescans(verifiers):
    for case in CASES:
        result = verifiers["cautious"].verify(Action.from_dict(case["action"]))
        assert result.probes == []
