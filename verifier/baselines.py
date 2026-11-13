"""Re-creations of the existing approaches from Weekly Report 3.

None of these systems publish code we can run, so each class below copies
the *decision logic* the report describes, on top of the same map and the
same graph code our own verifier uses. That keeps the comparison about how
each approach decides, not about who wrote a better graph library.

What each one is, and what it leaves out on purpose:

  StreamStyle      Simulates the action on its live model of the network,
                   checks the attack path is closed and nothing critical
                   breaks, then approves. Trusts the model completely. This
                   is exactly our old "naive" verifier, so it is an alias.
                   (Stream's post-execution check runs after the action, so
                   it can't prevent the damage this experiment counts.)

  VoscusStyle      Works out the blast radius and applies policy-as-code:
                   Allow / Warn / Hold / Stop. It is a general AI-agent
                   guard, so it never asks whether the action actually
                   stops the attacker, only what it might break.

  UnityGatewayStyle  Databricks-style permission check. Asks "is the agent
                   allowed to do this?" from the rules and the asset list
                   alone. No graph, no simulation.

  CipherAStyle     CIPHER-A's triage: simulate the outcome, then weigh
                   action risk, asset criticality and urgency to execute or
                   escalate. CIPHER-A asks an LLM to imagine the outcomes;
                   we can't reproduce that, so the outcome comes from the
                   map instead, which if anything flatters it (the map is
                   better grounded than an LLM guess). What it keeps is the
                   key idea: caution scales with how important the asset
                   is, not with how much is known about it.

  MorpheusStyle    D3 Morpheus grades evidence Confirmed / Inferred / Gap.
                   The report's suggested use: don't auto-approve when the
                   evidence around the action isn't confirmed. So it runs
                   the map check, and escalates any approval that touches a
                   host or relationship that isn't solidly confirmed. It
                   never gathers more evidence, and it doesn't ask whether
                   the weak evidence could actually change the answer.
"""

import networkx as nx

from models.verification_result import Decision
from verifier.graph_verifier import get_broken_services, get_critical_services, get_disabled_services
from verifier.pipeline import NaiveVerifier, Verifier
from verifier.simulator import simulate_action
from models.knowledge import CONFIRMED


class _Verdict:
    """The minimum the experiment reads from a result."""

    def __init__(self, decision, reasons):
        self.decision = decision
        self.reasons = reasons


def _endpoints(action):
    return [h for h in (action.target, action.source) if h]


StreamStyle = NaiveVerifier


class VoscusStyle:
    # Blast-radius sizes for the Warn band. Warn still lets the action run.
    WARN_AT = 1

    def __init__(self, environment, policy, view):
        self.policy = policy
        self.view = view

    def verify(self, action):
        deps = self.view.dependency_graph()
        after = simulate_action(deps, action)
        disabled = get_disabled_services(deps, after)
        affected = sorted(set(disabled) | set(get_broken_services(deps, after)))
        critical = get_critical_services(deps, affected)

        violations = self.policy.check(action, disabled)
        if violations:
            return _Verdict(Decision.REJECT, ["STOP: " + v for v in violations])
        if len(critical) > self.policy.max_critical_services_affected:
            return _Verdict(Decision.ESCALATE, [f"HOLD: would break {', '.join(critical)}"])
        if len(affected) >= self.WARN_AT:
            return _Verdict(Decision.APPROVE, [f"WARN: {len(affected)} service(s) affected"])
        return _Verdict(Decision.APPROVE, ["ALLOW: no blast radius"])


class UnityGatewayStyle:
    def __init__(self, environment, policy, view):
        self.environment = environment
        self.policy = policy

    def verify(self, action):
        disabled = [action.target] if action.action_type == "ISOLATE_HOST" else []
        violations = self.policy.check(action, disabled)
        if violations:
            return _Verdict(Decision.REJECT, ["DENY: " + v for v in violations])
        # Taking a critical asset offline is the kind of call that needs a
        # person's sign-off under a permission policy. A firewall rule is a
        # routine, permitted change.
        if action.action_type == "ISOLATE_HOST" and \
                self.environment.criticality(action.target) == "critical":
            return _Verdict(Decision.ESCALATE, ["REQUIRE APPROVAL: isolating a critical asset"])
        return _Verdict(Decision.APPROVE, ["ALLOW: agent is permitted to do this"])


class CipherAStyle:
    ACTION_RISK = {"ISOLATE_HOST": 1.0, "BLOCK_CONNECTION": 0.5}
    ASSET_WEIGHT = {"critical": 1.0, "high": 0.7, "medium": 0.4, "low": 0.2}
    ESCALATE_AT = 0.7      # risk score above this goes to a human...
    URGENT_HOPS = 2        # ...unless the attacker is this close to the target

    def __init__(self, environment, policy, view):
        self.environment = environment
        self.core = Verifier(environment, policy)
        self.view = view

    def verify(self, action):
        attack = self.view.attack_graph()
        result = self.core.analyze(action, self.view.dependency_graph(), attack)
        if result.decision != Decision.APPROVE:
            return result

        crit = self.environment.criticality(action.target)
        risk = self.ACTION_RISK[action.action_type] * self.ASSET_WEIGHT.get(crit, 0.5)
        start, target = self.environment.attacker_start, self.environment.attack_target
        try:
            hops = nx.shortest_path_length(attack, start, target)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            hops = None
        urgent = hops is not None and hops <= self.URGENT_HOPS
        if risk >= self.ESCALATE_AT and not urgent:
            return _Verdict(Decision.ESCALATE, [f"risk score {risk:.2f} on a {crit} asset, not urgent"])
        return result


class MorpheusStyle:
    def __init__(self, environment, policy, view):
        self.policy = policy
        self.view = view
        self.naive = NaiveVerifier(environment, policy, view)

    def verify(self, action):
        result = self.naive.verify(action)
        if result.decision != Decision.APPROVE:
            return result
        hosts = _endpoints(action)
        gaps = [h for h in hosts if self.view.is_gap(h, self.policy.coverage_threshold)]
        weak = [c for c in self.view.claims_touching(hosts)
                if self.view.claim_label(c, self.policy.known_edge_threshold) != CONFIRMED]
        if gaps or weak:
            why = [f"GAP: {h} is poorly monitored" for h in gaps]
            why += [f"{len(weak)} relationship(s) only INFERRED or in CONFLICT"] if weak else []
            return _Verdict(Decision.ESCALATE, why)
        return result


from verifier.mulval_baseline import MulvalImpactStyle, MulvalStyle  # noqa: E402

BASELINES = {
    "mulval": MulvalStyle,
    "mulval_impact": MulvalImpactStyle,
    "voscus": VoscusStyle,
    "unity": UnityGatewayStyle,
    "cipher": CipherAStyle,
    "morpheus": MorpheusStyle,
}
