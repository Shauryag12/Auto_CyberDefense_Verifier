"""The deterministic verifier: verify(action) -> VerificationResult.

It trusts whatever dependency graph it is given. Two ways we use it:

  * Oracle: given the ground-truth graph, it tells us what REALLY happens.
  * Naive baseline: given the partial observed graph, it behaves like a
    verifier that assumes its map is complete (the thing we improve on).

The uncertainty-aware verifier (verifier/uncertainity.py) also reuses
analyze() to evaluate each impact tier.
"""

from graphs.attack_graph import build_attack_graph
from graphs.dependency_graph import build_dependency_graph
from models.verification_result import VerificationResult
from verifier.decision_engine import decide
from verifier.graph_verifier import (
    get_broken_dependencies,
    get_critical_services,
    get_disabled_services,
    get_security_effect,
)
from verifier.simulator import simulate_action


class Verifier:
    def __init__(self, environment, policy, dependency_graph=None):
        self.environment = environment
        self.policy = policy
        self.attack_graph = build_attack_graph(environment)
        self.dependency_graph = (
            dependency_graph
            if dependency_graph is not None
            else build_dependency_graph(environment)
        )

    def verify(self, action):
        return self.analyze(action, self.dependency_graph)

    def analyze(self, action, dependency_graph):
        env = self.environment

        # 1. Security effect: does it actually stop the attacker?
        simulated_attack = simulate_action(self.attack_graph, action)
        security = get_security_effect(
            self.attack_graph, simulated_attack,
            env.attacker_start, env.attack_target,
        )

        # 2. Operational effect: what legitimate services break?
        simulated_deps = simulate_action(dependency_graph, action)
        disabled = get_disabled_services(dependency_graph, simulated_deps)
        broken = get_broken_dependencies(dependency_graph, simulated_deps)
        affected = sorted(set(disabled) | set(broken))
        critical = get_critical_services(dependency_graph, affected)

        # 3. Policy + decision
        violations = self.policy.check(action, disabled)
        decision, reasons = decide(security, critical, violations, self.policy)

        return VerificationResult(
            action=str(action),
            reachable_before=security["reachable_before"],
            reachable_after=security["reachable_after"],
            paths_before=security["paths_before"],
            paths_after=security["paths_after"],
            pct_paths_removed=security["pct_paths_removed"],
            disabled_services=disabled,
            broken_dependencies=broken,
            affected_services=affected,
            critical_services_affected=critical,
            policy_violations=violations,
            decision=decision,
            reasons=reasons,
        )
