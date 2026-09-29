"""Hard organisational rules. A violation means REJECT, no matter the benefit."""

import json


class PolicyEngine:
    def __init__(self, file_path):
        with open(file_path, "r") as file:
            data = json.load(file)

        self.protected_hosts = set(data.get("protected_hosts", []))
        self.max_critical_services_affected = data.get(
            "max_critical_services_affected", 0
        )
        self.escalate_on_partial_mitigation = data.get(
            "escalate_on_partial_mitigation", True
        )

        uncertainty = data.get("uncertainty", {})
        self.known_edge_threshold = uncertainty.get("known_edge_threshold", 0.7)
        self.coverage_threshold = uncertainty.get("coverage_threshold", 0.7)
        self.confidence_threshold = uncertainty.get("confidence_threshold", 0.8)
        self.evidence_budget = uncertainty.get("evidence_budget", 2)

    def check(self, action, disabled_services):
        """Return a list of human-readable policy violations (empty = OK)."""
        violations = []

        if action.action_type == "ISOLATE_HOST" and action.target in self.protected_hosts:
            violations.append(f"{action.target} is a protected host and cannot be isolated")

        for service in disabled_services:
            if service in self.protected_hosts and service != action.target:
                violations.append(f"action would take protected host {service} offline")

        return violations
