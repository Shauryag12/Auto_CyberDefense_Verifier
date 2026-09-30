"""Hard rules and the knobs that control how cautious the verifier is.

Keeping these in a file rather than in code means a security team can review
and change them the way they review firewall rules, without touching the
verifier's logic, and every verdict can be traced to a specific setting.
"""

import json

DEFAULT_RISK_LEVELS = {
    "low":    {"min_confidence": 0.60, "evidence_budget": 1},
    "medium": {"min_confidence": 0.75, "evidence_budget": 2},
    "high":   {"min_confidence": 0.90, "evidence_budget": 3},
}


class PolicyEngine:
    def __init__(self, file_path):
        with open(file_path, "r") as file:
            data = json.load(file)

        self.protected_hosts = set(data.get("protected_hosts", []))
        self.max_critical_services_affected = data.get("max_critical_services_affected", 0)
        self.escalate_on_partial_mitigation = data.get("escalate_on_partial_mitigation", True)

        u = data.get("uncertainty", {})
        self.known_edge_threshold = u.get("known_edge_threshold", 0.7)
        self.coverage_threshold = u.get("coverage_threshold", 0.7)
        self.risk_levels = u.get("risk_levels", DEFAULT_RISK_LEVELS)

        p = data.get("post_execution", {})
        self.rollback_on_unexpected_critical_outage = p.get(
            "rollback_on_unexpected_critical_outage", True
        )

    def check(self, action, disabled_services):
        """Return every rule the action breaks. An empty list means no objection."""
        violations = []

        if action.action_type == "ISOLATE_HOST" and action.target in self.protected_hosts:
            violations.append(f"{action.target} is a protected host and may never be isolated")

        # A protected host could also go offline indirectly. Catch that too,
        # otherwise the rule could be dodged by isolating something next to it.
        for service in disabled_services:
            if service in self.protected_hosts and service != action.target:
                violations.append(f"action would take protected host {service} offline")

        return violations
