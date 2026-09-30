"""The deterministic graph verifier.

Given one map and one action, it simulates the action, measures what breaks
and whether the attacker is stopped, checks the rules, and decides. It
trusts whatever map it's handed completely. That's deliberate: judging
whether the map is trustworthy is the uncertainty layer's job
(uncertainity.py), and keeping the two separate means each can be tested on
its own.

It's used three ways:
  * Oracle          - handed the ground truth, it tells us the right answer.
  * Naive baseline  - handed the observed map as if it were complete. This
                      is how most blast-radius tools behave today, and it's
                      what we're trying to beat.
  * Inside the uncertainty layer, once per impact tier.
"""

from graphs.attack_graph import build_attack_graph
from graphs.dependency_graph import build_dependency_graph
from models.verification_result import VerificationResult
from verifier.decision_engine import decide
from verifier.graph_verifier import (
    get_broken_services,
    get_critical_services,
    get_disabled_services,
    get_security_effect,
)
from verifier.simulator import simulate_action


class Verifier:
    def __init__(self, environment, policy):
        self.environment = environment
        self.policy = policy

    def analyze(self, action, dependency_graph, attack_graph):
        env = self.environment

        # 1. Security effect: does the action actually stop the attacker?
        attack_after = simulate_action(attack_graph, action)
        security = get_security_effect(
            attack_graph, attack_after, env.attacker_start, env.attack_target
        )

        # 2. Operational impact: which legitimate services stop working?
        deps_after = simulate_action(dependency_graph, action)
        disabled = get_disabled_services(dependency_graph, deps_after)
        broken = get_broken_services(dependency_graph, deps_after)
        affected = sorted(set(disabled) | set(broken))
        critical = get_critical_services(dependency_graph, affected)

        # 3. Rules first, then the benefit-versus-damage decision.
        violations = self.policy.check(action, disabled)
        decision, reasons = decide(security, critical, violations, self.policy)

        return VerificationResult(
            action=str(action),
            reachable_before=security["reachable_before"],
            reachable_after=security["reachable_after"],
            paths_before=security["paths_before"],
            paths_after=security["paths_after"],
            routes_before=security["routes_before"],
            routes_after=security["routes_after"],
            pct_paths_removed=security["pct_paths_removed"],
            remaining_route=security["remaining_route"],
            disabled_services=disabled,
            broken_services=broken,
            affected_services=affected,
            critical_services_affected=critical,
            policy_violations=violations,
            decision=decision,
            reasons=reasons,
        )


class OracleVerifier:
    """Answer key: the same checks run on the real network. It isn't
    available in practice. We use it to score the verifiers that are."""

    def __init__(self, environment, policy):
        self.core = Verifier(environment, policy)
        self.dependency_graph = build_dependency_graph(environment)
        self.attack_graph = build_attack_graph(environment)

    def verify(self, action):
        return self.core.analyze(action, self.dependency_graph, self.attack_graph)


class NaiveVerifier:
    """Treats every claim on the map as fact and ignores what it can't see.

    It reads the *live* map on each call, so if it's wired into the gateway
    it benefits from post-execution learning too. That's a fair comparison:
    the question is whether it avoids the damage in the first place.
    """

    def __init__(self, environment, policy, view):
        self.core = Verifier(environment, policy)
        self.view = view

    def verify(self, action):
        return self.core.analyze(action, self.view.dependency_graph(), self.view.attack_graph())
