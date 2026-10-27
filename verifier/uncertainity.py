"""Uncertainty-aware verification: the contribution of this project.

Every system in the related work (CIPHER-A, Stream, Voscus and the rest)
evaluates an action against *a* picture of the network and trusts that
picture. This verifier asks a different question first: does what I don't
know about the network actually matter for this decision?

To answer it, it evaluates the action against three pictures:

  KNOWN       only relationships we have strong, fresh evidence for
  POSSIBLE    every relationship anyone has reported, however weak
  WORST CASE  POSSIBLE, plus: every blind-spot host in the action's path
              might hide a critical service that depends on it, and every
              blind-spot host the attacker can still reach might hide a
              route to the target that no scanner has seen

If all three agree, the unknowns don't change the answer, so we decide
right away with no extra work. That's the common case, and it's what keeps
the approach cheap. If they disagree, the missing knowledge is exactly what
the decision hinges on, and the verifier:

  1. measures how much it trusts its map around this action (confidence),
  2. compares that against how much trust this action *needs*, which depends
     on what's at stake (risk level),
  3. if that isn't enough, re-scans the single host whose uncertainty
     matters most and tries again,
  4. and only if its evidence budget runs out hands the decision to a human.
"""

from dataclasses import dataclass, field

from models.knowledge import CONFIRMED, CONFLICT, GAP, INFERRED
from models.verification_result import Decision
from verifier.graph_verifier import get_broken_services, get_disabled_services
from verifier.pipeline import Verifier
from verifier.simulator import simulate_action

import networkx as nx


PHANTOM_DEPENDENT = "unseen_dependent_of_"


@dataclass
class UncertainVerificationResult:
    action: str
    decision: Decision
    confidence: float
    risk: str
    tiers: dict                                   # tier name -> VerificationResult
    rounds: list = field(default_factory=list)
    probes: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    evidence: list = field(default_factory=list)  # (label, description)

    @property
    def prediction(self):
        """What we expect to really happen if the action runs. POSSIBLE is our
        best estimate: it uses everything observed, without imagining
        things that haven't been."""
        return self.tiers["possible"]

    def summary(self):
        lines = [f"Action: {self.action}"]
        for r in self.rounds:
            d = r["decisions"]
            lines.append(
                f"  Round {r['round']}: confidence {r['confidence']:.2f} "
                f"(needs {r['required']:.2f}, {r['risk']} risk) | "
                f"known={d['known']} possible={d['possible']} worst={d['worst_case']}"
                f"  -> {r['status']}"
            )
            if r.get("probe"):
                p = r["probe"]
                found = "; ".join(p["found"]) or "nothing new"
                lines.append(f"    re-scanned {p['host']}: found {found}")
                if p["dropped"]:
                    lines.append(f"    dropped stale/wrong: {'; '.join(p['dropped'])}")

        lines.append(
            f"  DECISION: {self.decision.value}  (confidence {self.confidence:.2f}, "
            f"{self.risk} risk, {len(self.probes)} re-scan(s))"
        )
        for reason in self.reasons:
            lines.append(f"    - {reason}")

        if self.evidence:
            counts = {}
            for label, _ in self.evidence:
                counts[label] = counts.get(label, 0) + 1
            order = [CONFIRMED, INFERRED, CONFLICT, GAP]
            lines.append("  Evidence: " + " | ".join(
                f"{label} {counts[label]}" for label in order if label in counts
            ))
            for label, text in self.evidence:
                if label != CONFIRMED:
                    lines.append(f"    {label:<9} {text}")
        return "\n".join(lines)


class UncertaintyAwareVerifier:
    def __init__(self, environment, policy, view, truth, evidence_budget=None,
                 peer_check=True, learn_miss_rate=True, audit_warmup=5, calibrator=None):
        """
        view             the verifier's live knowledge (re-scans update it permanently)
        truth            ground truth, used ONLY to answer re-scans
        evidence_budget  override the risk-based budget. 0 turns off re-scanning,
                         which gives the "cautious" baseline.

        The two switches below are the fixes for the blind spot the first
        experiment found (doubt based only on coverage). They're switches so
        the experiment can turn each one off and measure what it's worth.

        peer_check       distrust a host whose map is missing things its peers have
        learn_miss_rate  trust the whole map less when re-scans keep finding surprises.
                         To have something to learn from, the first `audit_warmup`
                         approvals each spot-check their target even when it looks
                         well monitored, like a SOC auditing a sample of its data.

        (An earlier version also spot-checked every high-risk approval. The
        ablation showed it added nothing on top of the warm-up audits, which
        already look at the same hosts, so it was removed.)

        calibrator       turns the raw confidence score into a real probability
                         that acting on the map's best guess is right (see
                         verifier/calibration.py). Without one, the raw score is
                         used, which the experiment found to be far too modest.
        """
        self.core = Verifier(environment, policy)
        self.env = environment
        self.policy = policy
        self.view = view
        self.truth = truth
        self.budget_override = evidence_budget
        self.peer_check = peer_check
        self.learn_miss_rate = learn_miss_rate
        self.audit_warmup = audit_warmup if learn_miss_rate else 0
        self.calibrator = calibrator

    # ------------------------------------------------------------------
    # How much to trust what we see on one host
    # ------------------------------------------------------------------

    def trust(self, host):
        """Coverage says how well we watch a host. Trust also asks whether
        what we see there looks complete (peers) and how often the map has
        been caught out lately (learned miss rate)."""
        t = self.view.host_coverage(host)
        if self.view.is_fresh(host):
            return t
        if self.peer_check:
            t *= self.view.peer_completeness(host)
        if self.learn_miss_rate:
            t *= self.view.track_record()
        return t

    def doubtful(self, host):
        return self.trust(host) < self.policy.coverage_threshold

    def _rescan(self, host):
        was_trusted = not self.doubtful(host)
        result = self.view.probe(host, self.truth)
        self.view.record_audit(was_trusted, bool(result["found"]))
        return result

    # ------------------------------------------------------------------

    def verify(self, action):
        rounds, probes, probed = [], [], set()

        while True:
            tiers, region = self._evaluate_tiers(action)
            raw_confidence = self._confidence(region)
            confidence = (round(self.calibrator(raw_confidence), 2) if self.calibrator
                          else raw_confidence)
            risk = self._risk_level(action, tiers["possible"])
            required = self.policy.risk_levels[risk]["min_confidence"]
            budget = (self.policy.risk_levels[risk]["evidence_budget"]
                      if self.budget_override is None else self.budget_override)

            decisions = {name: res.decision for name, res in tiers.items()}
            agree = len(set(decisions.values())) == 1
            info = {
                "round": len(rounds) + 1, "confidence": confidence,
                "raw_confidence": raw_confidence, "risk": risk,
                "required": required,
                "decisions": {k: v.value for k, v in decisions.items()},
            }
            rounds.append(info)

            would_approve = (decisions["known"] == Decision.APPROVE if agree
                             else decisions["possible"] == Decision.APPROVE and confidence >= required)
            spot = self._audit_target(action, would_approve, probed, probes, budget)
            if spot:
                # About to say yes while the map's track record is still being
                # measured: look at the host itself once before trusting the
                # map about it. Coverage can't reveal a relationship that went
                # missing on a well-watched host; a fresh look can, and the
                # result tells us how reliable the map is in general.
                info["status"] = f"about to approve -> audit {spot}"
                result = self._rescan(spot)
                probed.add(spot)
                info["probe"] = result
                probes.append(result)
                continue

            if agree:
                info["status"] = "tiers agree, unknowns don't matter"
                return self._finish(action, decisions["known"], confidence, risk, tiers,
                                    rounds, probes, region, tiers["known"].reasons)

            if confidence >= required:
                info["status"] = "tiers disagree, but the map is trustworthy enough here"
                return self._finish(action, decisions["possible"], confidence, risk, tiers,
                                    rounds, probes, region,
                                    [f"confidence {confidence:.2f} meets the {required:.2f} "
                                     f"this {risk}-risk action needs"] + tiers["possible"].reasons)

            target = self._pick_probe(region, probed)
            if target is None or len(probes) >= budget:
                info["status"] = "UNCERTAIN and out of evidence budget -> human"
                return self._finish(
                    action, Decision.ESCALATE, confidence, risk, tiers, rounds, probes, region,
                    [f"the answer depends on things we can't see "
                     f"(known={decisions['known'].value}, worst={decisions['worst_case'].value}), "
                     f"and confidence {confidence:.2f} < {required:.2f} after "
                     f"{len(probes)} re-scan(s)"] + tiers["worst_case"].reasons,
                )

            info["status"] = f"UNCERTAIN -> re-scan {target}"
            result = self._rescan(target)
            probed.add(target)
            info["probe"] = result
            probes.append(result)

    def _audit_target(self, action, would_approve, probed, probes, budget):
        """The host to audit, or None.

        Only when about to approve, only while the map's track record is
        still being measured (the first few trusted scans), once per host
        (the view remembers a fresh scan), and within the evidence budget.
        """
        if not would_approve:
            return None
        if self.view.audits["trusted_scans"] >= self.audit_warmup:
            return None
        if len(probes) >= budget:
            return None
        host = action.target
        if host in probed or host not in self.view.hosts:
            return None
        if self.view.is_fresh(host):
            return None   # already scanned, nothing new to learn
        return host

    # ------------------------------------------------------------------
    # The three tiers
    # ------------------------------------------------------------------

    def _evaluate_tiers(self, action):
        threshold = self.policy.known_edge_threshold
        known_deps = self.view.dependency_graph(min_confidence=threshold)
        known_attack = self.view.attack_graph(min_confidence=threshold)
        possible_deps = self.view.dependency_graph()
        possible_attack = self.view.attack_graph()

        # The region is every host whose hidden relationships could change
        # the outcome: what the action takes down, what breaks as a result,
        # and wherever the attacker can still stand afterwards.
        deps_after = simulate_action(possible_deps, action)
        impact_region = set(get_disabled_services(possible_deps, deps_after))
        impact_region |= set(get_broken_services(possible_deps, deps_after))

        # The attacker's area matters both before and after the action. After,
        # because a blind spot there could hide a route that survives. Before,
        # because judging whether the action removes a route at all depends on
        # knowing the routes that exist now. Looking only at "after" once made
        # the verifier reject a correct isolation, since the hidden route ran
        # through a blind spot that only existed in the "before" picture.
        attack_after = simulate_action(possible_attack, action)
        attacker_region = self._attacker_foothold(possible_attack) | self._attacker_foothold(attack_after)

        worst_deps = self._worst_case_dependencies(possible_deps, impact_region)
        worst_attack = self._worst_case_attack(possible_attack)

        tiers = {
            "known": self.core.analyze(action, known_deps, known_attack),
            "possible": self.core.analyze(action, possible_deps, possible_attack),
            "worst_case": self.core.analyze(action, worst_deps, worst_attack),
        }
        endpoints = {action.target} | ({action.source} if action.source else set())
        endpoints &= set(possible_deps.nodes)
        region = impact_region | attacker_region | endpoints
        # The core is where doubt most directly decides the outcome: what the
        # action touches, and where the attacker could still be afterwards.
        # Re-scans look there first (see _pick_probe).
        self._core = impact_region | self._attacker_foothold(attack_after) | endpoints
        return tiers, region

    def _attacker_foothold(self, attack_graph):
        """Everywhere the attacker can reach, not counting the target itself."""
        start = self.env.attacker_start
        if start not in attack_graph:
            return set()
        return ({start} | nx.descendants(attack_graph, start)) - {self.env.attack_target}

    def _worst_case_dependencies(self, graph, impact_region):
        # A blind-spot host in the blast radius might be quietly supporting
        # something important. Assume it is: a critical service we've never
        # seen. That's exactly the payroll-export failure mode.
        worst = graph.copy()
        for host in impact_region:
            if host in worst and self.doubtful(host):
                phantom = PHANTOM_DEPENDENT + host
                worst.add_node(phantom, type="unknown", criticality="critical")
                worst.add_requirement(phantom, [host])
        return worst

    def _worst_case_attack(self, graph):
        # A blind-spot host the attacker can reach might have a route to the
        # target that no scanner has seen. Assume it does. The phantom routes
        # go into the graph *before* the action is simulated, so an action
        # that removes the blind-spot host also removes its phantom route.
        # That's the correct result: isolating a host closes its unknown doors too.
        worst = graph.copy()
        target = self.env.attack_target
        for host in self._attacker_foothold(graph):
            if self.doubtful(host):
                worst.add_edge(host, target, technique="unobserved route (assumed)", confidence=0.0)
        return worst

    # ------------------------------------------------------------------
    # Confidence, risk and where to look next
    # ------------------------------------------------------------------

    def _confidence(self, region):
        """How far to trust the map around this action, from 0 to 1.

        = (trust of the least-trusted host in the region)
          x (certainty of every claim touching the region)

        We take the weakest host rather than an average, because one blind
        spot is enough to hide the thing that hurts you. Certainty is
        max(c, 1 - c): a claim at 0.95 or 0.05 is clear either way, while a
        claim at 0.5, like a conflict between two sources, is a coin flip,
        and that's what should drag confidence down.

        This formula is a first design, not a calibrated probability.
        Checking whether "0.8" really means right about 80% of the time is
        part of the experiment stage.
        """
        if not region:
            return 1.0
        coverage = min(self.trust(h) for h in region if h in self.view.hosts)
        certainty = 1.0
        for claim in self.view.claims_touching(region):
            c = self.view.claim_confidence(claim)
            certainty *= max(c, 1 - c)
        return round(coverage * certainty, 2)

    def _risk_level(self, action, possible):
        """How much is at stake, which sets how sure we need to be.

        Borrowed from how analysts actually triage: blocking one port on a
        low-value box doesn't justify a long investigation, while pulling a
        high-value server offline does. Uncertainty tolerance should scale
        with the damage a wrong call could do.
        """
        target_crit = self.env.criticality(action.target) if action.target in self.env.host_ids else "low"
        if possible.critical_services_affected or target_crit in ("high", "critical"):
            return "high"
        if action.action_type == "ISOLATE_HOST" or possible.affected_services:
            return "medium"
        return "low"

    def _pick_probe(self, region, already_probed):
        """Re-scan the host whose uncertainty is hurting us most.

        Scanning everything would be slow and noisy. The region already limits
        us to hosts that matter for this decision, and within it we pick the
        biggest source of doubt: the worst blind spot, or an endpoint of the
        shakiest claim.
        """
        scores = {}
        for host in region:
            if host in self.view.hosts:
                scores[host] = 1 - self.trust(host)
        for claim in self.view.claims_touching(region):
            c = self.view.claim_confidence(claim)
            doubt = 1 - max(c, 1 - c)
            hosts = ([claim.key[0], *claim.key[1]] if claim.kind == "dependency"
                     else list(claim.key))
            for host in hosts:
                if host in region:
                    scores[host] = max(scores.get(host, 0), doubt)

        # Doubt about a host the action directly involves counts double. A
        # blind spot on the attacker's current routes still matters (it decides
        # whether the action removes anything at all), but less directly than
        # a blind spot on the host being isolated.
        weighted = {h: s * (1.0 if h in self._core else 0.5) for h, s in scores.items()}
        candidates = [(w, h) for h, w in weighted.items() if h not in already_probed and scores[h] > 0.05]
        return max(candidates)[1] if candidates else None

    # ------------------------------------------------------------------

    def _evidence_report(self, region):
        threshold = self.policy.known_edge_threshold
        report = []
        for claim in sorted(self.view.claims_touching(region), key=lambda c: c.describe()):
            label = self.view.claim_label(claim, threshold)
            conf = self.view.claim_confidence(claim)
            sources = ", ".join(sorted({o.source for o in claim.observations}))
            report.append((label, f"{claim.describe()}  [{conf:.2f} from {sources}]"))
        for host in sorted(region):
            if host in self.view.hosts and self.doubtful(host):
                cov = self.view.host_coverage(host)
                why = f"only {cov:.0%} effective monitoring coverage"
                if cov >= self.policy.coverage_threshold:
                    why = (f"{cov:.0%} coverage, but its map looks incomplete "
                           f"(trust {self.trust(host):.0%})")
                report.append((GAP, f"{host}: {why}"))
        return report

    def _finish(self, action, decision, confidence, risk, tiers, rounds, probes, region, reasons):
        return UncertainVerificationResult(
            action=str(action), decision=decision, confidence=confidence, risk=risk,
            tiers=tiers, rounds=rounds, probes=probes, reasons=list(reasons),
            evidence=self._evidence_report(region),
        )
