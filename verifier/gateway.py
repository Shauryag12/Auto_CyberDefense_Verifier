"""The runtime interceptor: the only door between the agent and the network.

A verifier that the agent can route around is decoration. The gateway is
what makes verification mandatory: the agent never talks to the firewall or
the EDR directly. It submits an action here, and the action only reaches the
executor if the verifier approves it (the same principle as Databricks'
Unity Gateway, applied to security actions).

It also closes the loop that most systems leave open:

  verify -> execute -> observe -> compare with the prediction
         -> (roll back if it hurt something we didn't expect)
         -> repair the map -> better next decision

and it writes everything to an audit log, so any autonomous action can be
reconstructed afterwards: what was proposed, what was predicted, what really
happened, and what the system learned.
"""

from dataclasses import dataclass, field

from models.verification_result import Decision
from verifier.post_execution import compare, learn_from


@dataclass
class AuditRecord:
    step: int
    action: str
    decision: str
    confidence: float = None
    rescans_before_decision: int = 0
    executed: bool = False
    discrepancy: str = ""
    rolled_back: bool = False
    learned: list = field(default_factory=list)
    queued_for_human: bool = False
    reasons: list = field(default_factory=list)


class VerificationGateway:
    def __init__(self, verifier, executor, view, truth, policy):
        self.verifier = verifier
        self.executor = executor
        self.view = view            # the live map, shared with the verifier
        self.truth = truth          # only used to answer re-scans
        self.policy = policy
        self.audit_log = []
        self.human_queue = []

    def submit(self, action):
        result = self.verifier.verify(action)
        record = AuditRecord(
            step=len(self.audit_log) + 1,
            action=str(action),
            decision=result.decision.value,
            confidence=getattr(result, "confidence", None),
            rescans_before_decision=len(getattr(result, "probes", [])),
            reasons=list(result.reasons),
        )

        if result.decision == Decision.ESCALATE:
            # A human decides. We never act on an escalated action ourselves.
            record.queued_for_human = True
            self.human_queue.append((action, result))

        elif result.decision == Decision.APPROVE:
            self._execute_and_check(action, result, record)

        self.audit_log.append(record)
        return record

    def _execute_and_check(self, action, result, record):
        outcome = self.executor.execute(action)
        record.executed = True
        self.view.record_executed(action)

        # The naive verifier's result *is* its prediction. The uncertainty-aware
        # one carries three tiers and exposes its best estimate as .prediction.
        prediction = getattr(result, "prediction", result)
        discrepancy = compare(prediction, outcome)
        record.discrepancy = discrepancy.describe()

        if not discrepancy.any:
            return

        # Undo first, learn second. Restoring a broken critical service is
        # more urgent than understanding why it broke.
        critical_surprise = [
            s for s in discrepancy.unexpected_breaks
            if s in self.view.hosts and self.view.environment.criticality(s) == "critical"
        ]
        if critical_surprise and self.policy.rollback_on_unexpected_critical_outage:
            if self.executor.rollback(action):
                self.view.forget_executed(action)
                record.rolled_back = True

        for finding in learn_from(discrepancy, self.view, self.truth):
            if finding["found"] or finding["dropped"]:
                record.learned.append(
                    f"{finding['host']}: +{len(finding['found'])} "
                    f"({'; '.join(finding['found']) or '-'})"
                    + (f", -{len(finding['dropped'])}" if finding["dropped"] else "")
                )
