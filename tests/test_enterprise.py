"""The production-style scenario: a map built from simulated monitoring, and
actions generated from six attacker footholds. These tests pin down the
properties we'd report, not individual verdicts."""

import json

import pytest

from main import evaluate, grade, load, run_part_b, scenario_dir
from tools.build_view import build

NAME = "enterprise"


@pytest.fixture(scope="module")
def rows():
    env, policy = load(NAME)
    return evaluate(env, policy, NAME)


def test_view_is_reproducible_from_monitoring_rules(tmp_path):
    # The committed map must be exactly what the rules produce. Otherwise
    # someone hand-edited it, and the results would no longer be about the
    # monitoring rules.
    committed = json.loads((scenario_dir(NAME) / "verifier_view.json").read_text())
    for f in ("environment.json", "observability.json"):
        (tmp_path / f).write_text((scenario_dir(NAME) / f).read_text())
    _, rebuilt = build(tmp_path)
    assert rebuilt == committed


def test_monitoring_produces_realistic_blind_spots():
    view = json.loads((scenario_dir(NAME) / "verifier_view.json").read_text())
    seen_attack = {(e["from"], e["to"]) for e in view["attack_paths"]}
    # Nothing can see undocumented access or secrets on hosts without an agent.
    assert ("legacy_erp", "db_orders_primary") not in seen_attack
    assert ("file_server", "dc_1") not in seen_attack
    # A monthly job is invisible in 14 days of logs, and nobody documented it.
    seen_deps = {(d["service"], tuple(d.get("needs", d.get("needs_one_of")))) for d in view["dependencies"]}
    assert ("payroll_export", ("ws_finance",)) not in seen_deps
    # A stale CMDB entry survives, but it's contradicted by fresh flow logs.
    stale = [d for d in view["dependencies"] if d["service"] == "storefront" and d.get("needs") == ["legacy_erp"]]
    assert stale and any(e.get("observed") is False for e in stale[0]["evidence"])


def test_generates_a_meaningful_number_of_actions(rows):
    assert len(rows) >= 50
    assert {case["foothold"] for case, _ in rows} >= {"ws_finance", "ws_eng_2", "web_2", "vpn_gateway"}


def test_aware_makes_no_unsafe_approvals(rows):
    for case, results in rows:
        assert grade(results["aware"].decision, results["oracle"].decision) != "UNSAFE", case["name"]


def test_aware_beats_both_baselines(rows):
    def errors(n):
        return sum(grade(r[n].decision, r["oracle"].decision) != "ok" for _, r in rows)
    assert errors("aware") < errors("naive")
    assert errors("aware") < errors("cautious")


def test_naive_is_actually_fooled(rows):
    # If the naive baseline never failed, the scenario would be too easy to mean anything.
    unsafe = [c["name"] for c, r in rows if grade(r["naive"].decision, r["oracle"].decision) == "UNSAFE"]
    assert unsafe


def test_redundant_web_tier_isolation_breaks_no_service(rows):
    for case, results in rows:
        if case["name"] == "[web_2] ISOLATE_HOST web_2":
            assert results["oracle"].critical_services_affected == []
            return
    pytest.fail("web_2 case not generated")


def test_full_incident(capsys):
    env, policy = load(NAME)
    stats = run_part_b(env, policy, NAME)
    assert stats["aware"]["Outages caused (unpredicted)"] == 0
    assert stats["naive"]["Outages caused (unpredicted)"] >= 1
