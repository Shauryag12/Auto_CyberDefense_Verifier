"""The deterministic verifier on ground truth (the oracle)."""

import json

import pytest

from models.action import Action
from models.verification_result import Decision
from tests.conftest import DATA_DIR
from verifier.pipeline import OracleVerifier

with open(DATA_DIR / "test_cases.json") as f:
    CASES = json.load(f)


@pytest.fixture
def oracle(environment, policy):
    return OracleVerifier(environment, policy)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_oracle_decisions(oracle, case):
    assert oracle.verify(Action.from_dict(case["action"])).decision == Decision(case["expected"]["oracle"])


def test_redundancy_means_no_outage(oracle):
    result = oracle.verify(Action("ISOLATE_HOST", "app_server_1"))
    assert result.broken_services == {}
    assert result.critical_services_affected == []


def test_indirect_impact_is_explained(oracle):
    result = oracle.verify(Action("ISOLATE_HOST", "web_server"))
    assert "customer_site" in result.broken_services
    assert result.broken_services["customer_site"] == ["web_server"]


def test_hidden_dependency_is_real(oracle):
    result = oracle.verify(Action("ISOLATE_HOST", "employee_pc"))
    assert "payroll_export" in result.critical_services_affected


def test_partial_fix_names_the_surviving_route(oracle):
    result = oracle.verify(Action("BLOCK_CONNECTION", "web_server", source="jump_box"))
    assert result.remaining_route == ["employee_pc", "jump_box", "database"]


def test_useless_action_rejected(oracle):
    result = oracle.verify(Action("BLOCK_CONNECTION", "database", source="customer_site"))
    assert result.decision == Decision.REJECT


def test_invalid_action_rejected_at_construction():
    with pytest.raises(ValueError):
        Action("DELETE_EVERYTHING", "database")
