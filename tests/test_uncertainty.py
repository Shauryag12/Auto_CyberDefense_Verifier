"""The uncertainty-aware verifier and the baselines it is compared against."""

import json

import pytest

from main import build_verifiers, fresh_view
from models.action import Action
from models.verification_result import Decision
from tests.conftest import DATA_DIR
from verifier.uncertainity import UncertaintyAwareVerifier

with open(DATA_DIR / "test_cases.json") as f:
    CASES = json.load(f)


@pytest.mark.parametrize("name", ["naive", "cautious", "aware"])
@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_expected_decisions(environment, policy, case, name):
    verifier = build_verifiers(environment, policy)[name]
    result = verifier.verify(Action.from_dict(case["action"]))
    assert result.decision == Decision(case["expected"][name])


def test_aware_never_approves_what_reality_would_not(environment, policy):
    # The core safety property: with an incomplete map, it still never green-lights harm.
    for case in CASES:
        v = build_verifiers(environment, policy)
        action = Action.from_dict(case["action"])
        if v["aware"].verify(action).decision == Decision.APPROVE:
            assert v["oracle"].verify(action).decision == Decision.APPROVE, case["name"]


def aware(environment, policy, **kw):
    return UncertaintyAwareVerifier(environment, policy, fresh_view(environment), environment, **kw)


def test_hidden_dependency_found_by_rescan(environment, policy):
    result = aware(environment, policy).verify(Action("ISOLATE_HOST", "employee_pc"))
    assert result.rounds[0]["status"].startswith("UNCERTAIN")
    assert result.probes[0]["host"] == "employee_pc"
    assert "payroll_export needs employee_pc" in result.probes[0]["found"]


def test_hidden_attack_route_found_by_rescan(environment, policy):
    result = aware(environment, policy).verify(Action("BLOCK_CONNECTION", "web_server", source="jump_box"))
    assert "attacker jump_box -> database" in result.probes[0]["found"]
    assert result.decision == Decision.ESCALATE


def test_stable_decisions_skip_rescanning(environment, policy):
    # All tiers agree, so the unknowns can't change the answer and no re-scan is spent.
    for target in ("app_server_1", "web_server", "database"):
        assert aware(environment, policy).verify(Action("ISOLATE_HOST", target)).probes == []


def test_risk_level_scales_with_stakes(environment, policy):
    v = aware(environment, policy)
    assert v.verify(Action("BLOCK_CONNECTION", "web_server", source="jump_box")).risk == "low"
    assert v.verify(Action("ISOLATE_HOST", "jump_box")).risk == "medium"
    assert v.verify(Action("ISOLATE_HOST", "web_server")).risk == "high"


def test_evidence_budget_is_respected(environment, policy):
    # With a budget of 1, isolating the jump box (which needs 2 re-scans) can't be resolved.
    result = aware(environment, policy, evidence_budget=1).verify(Action("ISOLATE_HOST", "jump_box"))
    assert len(result.probes) == 1
    assert result.decision == Decision.ESCALATE


def test_evidence_report_surfaces_conflicts_and_gaps(environment, policy):
    result = aware(environment, policy).verify(Action("ISOLATE_HOST", "app_server_1"))
    labels = {label for label, _ in result.evidence}
    assert {"CONFLICT", "GAP"} <= labels
