"""Turns the raw security/operational analysis into APPROVE / ESCALATE / REJECT.

Order of checks:
  1. Policy violation                  -> REJECT
  2. Action removes no attack paths    -> REJECT (useless, only causes risk)
  3. Critical services over the limit  -> ESCALATE (security vs uptime trade-off)
  4. Attacker can still reach target   -> ESCALATE (partial mitigation)
  5. Otherwise                         -> APPROVE
"""

from models.verification_result import Decision


def decide(security, critical_affected, policy_violations, policy):
    reasons = []

    if policy_violations:
        return Decision.REJECT, list(policy_violations)

    if security["reachable_before"] and security["paths_after"] >= security["paths_before"]:
        return Decision.REJECT, ["action does not remove any attack path"]

    decision = Decision.APPROVE

    if len(critical_affected) > policy.max_critical_services_affected:
        decision = Decision.ESCALATE
        reasons.append(
            f"{len(critical_affected)} critical service(s) affected: "
            f"{', '.join(critical_affected)}"
        )

    if security["reachable_after"] and policy.escalate_on_partial_mitigation:
        decision = Decision.ESCALATE
        reasons.append(
            f"partial mitigation: {security['paths_after']} attack path(s) remain"
        )

    if decision == Decision.APPROVE:
        reasons.append("all attack paths removed with no critical impact")

    return decision, reasons
