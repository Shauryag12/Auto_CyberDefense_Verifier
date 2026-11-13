"""The knowledge model: evidence, conflicts, labels, blind spots, re-scans."""

import pytest

from models.knowledge import CONFIRMED, CONFLICT, INFERRED, Claim, Observation


def claim_for(view, kind, key):
    return view.claims[(kind, key)]


def test_hidden_relationships_are_missing_from_the_view(view):
    assert ("dependency", ("payroll_export", ("employee_pc",))) not in view.claims
    assert ("attack", ("jump_box", "database")) not in view.claims


def test_fresh_direct_telemetry_is_confirmed(view, policy):
    c = claim_for(view, "dependency", ("app_server_1", ("database",)))
    assert view.claim_label(c, policy.known_edge_threshold) == CONFIRMED


def test_contradicting_sources_are_flagged_as_conflict(view, policy):
    c = claim_for(view, "dependency", ("app_server_2", ("auth_server",)))
    assert view.claim_label(c, policy.known_edge_threshold) == CONFLICT
    assert view.claim_confidence(c) < 0.2   # the fresh "saw nothing" outweighs the CMDB


def test_confidence_decays_with_age(view):
    fresh = Claim("dependency", ("x", ("y",)), [Observation("flow_logs", 0)])
    old = Claim("dependency", ("x", ("y",)), [Observation("flow_logs", 60)])
    assert view.claim_confidence(old) == pytest.approx(view.claim_confidence(fresh) * 0.25)


def test_agreeing_sources_reinforce_each_other(view):
    one = Claim("dependency", ("x", ("y",)), [Observation("cmdb", 0)])
    two = Claim("dependency", ("x", ("y",)), [Observation("cmdb", 0), Observation("config_file", 0)])
    assert view.claim_confidence(two) > view.claim_confidence(one)


def test_weak_old_evidence_is_inferred(view, policy):
    c = Claim("dependency", ("x", ("y",)), [Observation("config_file", 40)])
    assert view.claim_label(c, policy.known_edge_threshold) == INFERRED


def test_blind_spots(view, policy):
    assert view.is_gap("jump_box", policy.coverage_threshold)
    assert view.is_gap("employee_pc", policy.coverage_threshold)
    assert not view.is_gap("web_server", policy.coverage_threshold)


def test_known_graph_excludes_conflicted_dependency(view, policy):
    known = view.dependency_graph(policy.known_edge_threshold)
    possible = view.dependency_graph()
    assert not known.has_link("app_server_2", "auth_server")
    assert possible.has_link("app_server_2", "auth_server")


def test_probe_reveals_hidden_and_fixes_blind_spot(view, environment):
    result = view.probe("employee_pc", environment)
    assert "payroll_export needs employee_pc" in result["found"]
    assert view.host_coverage("employee_pc") == 1.0


def test_probe_resolves_conflict(view, environment, policy):
    view.probe("app_server_2", environment)
    c = claim_for(view, "dependency", ("app_server_2", ("auth_server",)))
    assert view.claim_label(c, policy.known_edge_threshold) == CONFIRMED


def test_probe_drops_claims_that_are_wrong(view, environment):
    view.claims[("attack", ("web_server", "dns"))] = Claim(
        "attack", ("web_server", "dns"), [Observation("cmdb", 100)]
    )
    result = view.probe("web_server", environment)
    assert "attacker web_server -> dns" in result["dropped"]


def test_copy_is_independent(view, environment):
    clone = view.copy()
    clone.probe("employee_pc", environment)
    assert ("dependency", ("payroll_export", ("employee_pc",))) not in view.claims


# --- Imperfect re-scans -------------------------------------------------

class _NeverSees:
    """A scanner rng whose every draw misses."""

    def random(self):
        return 1.0


def test_an_imperfect_scan_only_earns_as_much_trust_as_the_scanner(view, environment):
    view.set_scanner(0.6, _NeverSees())
    view.probe("employee_pc", environment)
    assert view.host_coverage("employee_pc") == pytest.approx(0.6)


def test_an_imperfect_scan_can_miss_a_hidden_relationship(view, environment):
    view.set_scanner(0.6, _NeverSees())
    result = view.probe("employee_pc", environment)
    assert result["found"] == []
    assert ("dependency", ("payroll_export", ("employee_pc",))) not in view.claims


def test_a_miss_weakens_a_claim_instead_of_deleting_it(view, environment):
    # A real relationship the scan failed to see stays on the map, just
    # less believed: an imperfect scanner's silence isn't proof.
    key = ("dependency", ("app_server_1", ("database",)))
    before = view.claim_confidence(view.claims[key])
    view.set_scanner(0.6, _NeverSees())
    view.probe("app_server_1", environment)
    assert key in view.claims
    assert view.claim_confidence(view.claims[key]) < before
