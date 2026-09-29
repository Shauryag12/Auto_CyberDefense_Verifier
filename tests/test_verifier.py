"""Tests for the deterministic verifier running on full ground truth (oracle)."""

import json

import pytest

from models.action import Action
from models.verification_result import Decision
from tests.conftest import DATA_DIR

with open(DATA_DIR / "test_cases.json") as f:
    CASES = json.load(f)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_oracle_decisions(verifier, case):
    result = verifier.verify(Action.from_dict(case["action"]))
    assert result.decision == Decision(case["expected"]["oracle"])


def test_indirect_impact_is_detected(verifier):
    """customer_site is two hops from app_server but must still be flagged."""
    result = verifier.verify(Action("ISOLATE_HOST", "app_server"))

    assert "customer_site" in result.broken_dependencies
    assert "app_server" in result.broken_dependencies["customer_site"]
    assert "customer_site" in result.critical_services_affected


def test_downstream_services_are_not_flagged(verifier):
    """The database doesn't depend on app_server, so it isn't broken."""
    result = verifier.verify(Action("ISOLATE_HOST", "app_server"))

    assert "database" not in result.affected_services
    assert "auth_server" not in result.affected_services


def test_partial_mitigation_metrics(verifier):
    result = verifier.verify(Action("ISOLATE_HOST", "app_server"))

    assert result.paths_before == 2
    assert result.paths_after == 1
    assert result.pct_paths_removed == 50.0
    assert result.reachable_after is True


def test_invalid_action_type_rejected_at_construction():
    with pytest.raises(ValueError):
        Action("DELETE_EVERYTHING", "database")
