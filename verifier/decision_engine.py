"""Turns measurements into APPROVE / ESCALATE / REJECT.

The checks run in a deliberate order. Hard rules come first, because no
amount of security benefit justifies breaking one. Uselessness comes next:
an action that doesn't reduce the attacker's options is pure risk with no
reward. Only then do we weigh benefit against damage, and anything that
involves a real trade-off goes to a human rather than being settled by a
formula.
"""

from models.verification_result import Decision


def decide(security, critical_affected, policy_violations, policy):
    if policy_violations:
        return Decision.REJECT, list(policy_violations)

    if not security["reachable_before"]:
        # Nothing to defend against on this map. Acting anyway would only
        # cause disruption. Under uncertainty this can also mean the map is
        # missing the attacker's route, which the tiers will catch.
        return Decision.REJECT, ["no known attacker route to the target, so the action has nothing to stop"]

    if security["paths_after"] >= security["paths_before"]:
        return Decision.REJECT, ["action does not remove any attack path"]

    decision = Decision.APPROVE
    reasons = []

    if len(critical_affected) > policy.max_critical_services_affected:
        decision = Decision.ESCALATE
        reasons.append(f"critical service(s) would break: {', '.join(critical_affected)}")

    if security["reachable_after"] and policy.escalate_on_partial_mitigation:
        decision = Decision.ESCALATE
        route = " -> ".join(security["remaining_route"] or [])
        reasons.append(
            f"partial fix only: {security['paths_after']} attack path(s) remain, e.g. {route}"
        )

    if decision == Decision.APPROVE:
        reasons.append("cuts every attack path without breaking a critical service")

    return decision, reasons
