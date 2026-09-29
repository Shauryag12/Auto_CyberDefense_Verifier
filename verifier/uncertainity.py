"""Uncertainty-aware verification: the research contribution.

The naive verifier trusts its dependency map as if it were complete.
This one asks three questions about every proposed action:

  KNOWN       What breaks, using only edges we are confident about?
  POSSIBLE    What breaks if every edge we've ever observed is real?
  WORST CASE  What breaks if poorly-monitored hosts also have critical
              dependents we have never seen?

If all three tiers lead to the same decision, uncertainty doesn't matter and
we return that decision. If they disagree, we compute a verification
confidence score. High confidence: trust the observed map (POSSIBLE tier).
Low confidence: the verdict is UNCERTAIN, so we gather evidence (re-scan the
least-certain host) and try again. If the evidence budget runs out and the
tiers still disagree, a human decides (ESCALATE).
"""

from dataclasses import dataclass, field

from models.verification_result import Decision
from verifier.simulator import simulate_action
from verifier.graph_verifier import get_broken_dependencies, get_disabled_services


PHANTOM_PREFIX = "unseen_dependent_of_"


# ---------------------------------------------------------------------------
# Result object
# ---------------------------------------------------------------------------

@dataclass
class UncertainVerificationResult:
    action: str
    decision: Decision
    confidence: float
    tiers: dict                       # "known" / "possible" / "worst_case" -> VerificationResult
    rounds: list = field(default_factory=list)
    probes: list = field(default_factory=list)
    reasons: list = field(default_factory=list)

    def summary(self):
        lines = [f"Action: {self.action}"]

        for r in self.rounds:
            d = r["decisions"]
            lines.append(
                f"  Round {r['round']}: confidence {r['confidence']:.2f} | "
                f"known={d['known']}  possible={d['possible']}  "
                f"worst={d['worst_case']}  -> {r['status']}"
            )
            if r.get("probe"):
                p = r["probe"]
                found = ", ".join(f"{a}->{b}" for a, b in p["added"]) or "nothing new"
                gone = ", ".join(f"{a}->{b}" for a, b in p["removed"])
                lines.append(f"    Re-scanned {p['host']}: found {found}"
                             + (f"; stale edges removed: {gone}" if gone else ""))

        lines.append(f"  DECISION: {self.decision.value} "
                     f"(confidence {self.confidence:.2f}, {len(self.probes)} re-scan(s))")
        for reason in self.reasons:
            lines.append(f"    - {reason}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Verifier
# ---------------------------------------------------------------------------

class UncertaintyAwareVerifier:
    def __init__(self, base_verifier, view, true_dependency_graph, evidence_budget=None):
        """
        base_verifier:          a Verifier (reused to analyze each tier)
        view:                   KnowledgeView, the verifier's partial map
        true_dependency_graph:  ground truth, ONLY used to simulate probes
        evidence_budget:        override policy budget; 0 = never re-scan
                                (the "cautious" ablation baseline)
        """
        self.base = base_verifier
        self.policy = base_verifier.policy
        self.initial_view = view
        self.truth = true_dependency_graph
        self.evidence_budget = (
            self.policy.evidence_budget if evidence_budget is None else evidence_budget
        )

    def verify(self, action):
        # Work on a copy so each action starts from the same knowledge.
        view = self.initial_view.copy()
        rounds, probes = [], []
        probed = set()

        while True:
            tiers, region = self._evaluate_tiers(action, view)
            confidence = self._confidence(view, region)
            decisions = {name: res.decision for name, res in tiers.items()}
            stable = len(set(decisions.values())) == 1

            round_info = {
                "round": len(rounds) + 1,
                "confidence": confidence,
                "decisions": {k: v.value for k, v in decisions.items()},
            }
            rounds.append(round_info)

            # Case 1: uncertainty doesn't change the answer.
            if stable:
                round_info["status"] = "tiers agree"
                return self._finish(action, decisions["known"], confidence, tiers,
                                    rounds, probes,
                                    ["all impact tiers agree"] + tiers["known"].reasons)

            # Case 2: tiers disagree but we trust our map enough.
            if confidence >= self.policy.confidence_threshold:
                round_info["status"] = "confident, using observed map"
                return self._finish(action, decisions["possible"], confidence, tiers,
                                    rounds, probes,
                                    ["tiers disagree but confidence is high"]
                                    + tiers["possible"].reasons)

            # Case 3: UNCERTAIN. Gather evidence if we can.
            target = self._pick_probe(view, region, probed)
            if target is None or len(probes) >= self.evidence_budget:
                round_info["status"] = "UNCERTAIN, evidence budget exhausted"
                return self._finish(
                    action, Decision.ESCALATE, confidence, tiers, rounds, probes,
                    [f"tiers disagree ({_fmt(decisions)}) and confidence "
                     f"{confidence:.2f} < {self.policy.confidence_threshold}",
                     "could not resolve with available evidence; human review needed"]
                    + tiers["worst_case"].reasons,
                )

            round_info["status"] = f"{Decision.UNCERTAIN.value} -> re-scan {target}"
            added, removed = view.probe(target, self.truth)
            probed.add(target)
            probe = {"host": target, "added": added, "removed": removed}
            round_info["probe"] = probe
            probes.append(probe)

    # ------------------------------------------------------------------

    def _evaluate_tiers(self, action, view):
        known_graph = view.known_graph(self.policy.known_edge_threshold)
        possible_graph = view.possible_graph()

        # Impact region = hosts touched by the action on the observed map.
        simulated = simulate_action(possible_graph, action)
        region = set(get_disabled_services(possible_graph, simulated))
        region |= set(get_broken_dependencies(possible_graph, simulated))
        endpoints = {action.target} | ({action.source} if action.source else set())

        worst_graph = self._worst_case_graph(possible_graph, view, region)

        tiers = {
            "known": self.base.analyze(action, known_graph),
            "possible": self.base.analyze(action, possible_graph),
            "worst_case": self.base.analyze(action, worst_graph),
        }
        return tiers, region | (endpoints & set(possible_graph.nodes))

    def _worst_case_graph(self, possible_graph, view, region):
        """Assume every poorly-monitored host in the impact region has a
        critical dependent we have never observed."""
        graph = possible_graph.copy()
        for node in region:
            if view.host_coverage(node) < self.policy.coverage_threshold:
                phantom = PHANTOM_PREFIX + node
                graph.add_node(phantom, type="unknown", criticality="critical")
                graph.add_edge(phantom, node)
        return graph

    def _confidence(self, view, region):
        """Verification confidence in [0, 1].

        = (worst host coverage in the impact region)
          x (product of edge certainties for observed edges touching it)

        Edge certainty is max(c, 1 - c): an edge at 0.95 or 0.05 is
        near-certain (exists / doesn't), an edge at 0.5 is a coin flip.
        """
        if not region:
            return 1.0

        coverage = min(view.host_coverage(n) for n in region)

        certainty = 1.0
        for edge in view.edges:
            if edge[0] in region or edge[1] in region:
                c = view.edge_confidence(edge)
                certainty *= max(c, 1 - c)

        return round(coverage * certainty, 2)

    def _pick_probe(self, view, region, already_probed):
        """Re-scan the host whose uncertainty hurts confidence the most."""
        scores = {}
        for node in region:
            scores[node] = 1 - view.host_coverage(node)
        for edge in view.edges:
            if edge[0] in region or edge[1] in region:
                c = view.edge_confidence(edge)
                edge_uncertainty = 1 - max(c, 1 - c)
                for node in edge:
                    scores[node] = max(scores.get(node, 0), edge_uncertainty)

        candidates = [
            (score, node) for node, score in scores.items()
            if node not in already_probed and score > 0
        ]
        if not candidates:
            return None
        return max(candidates)[1]

    def _finish(self, action, decision, confidence, tiers, rounds, probes, reasons):
        return UncertainVerificationResult(
            action=str(action),
            decision=decision,
            confidence=confidence,
            tiers=tiers,
            rounds=rounds,
            probes=probes,
            reasons=reasons,
        )


def _fmt(decisions):
    return ", ".join(f"{k}={v.value}" for k, v in decisions.items())
