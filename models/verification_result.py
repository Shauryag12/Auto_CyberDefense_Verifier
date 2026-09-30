from dataclasses import dataclass, field, asdict
from enum import Enum


class Decision(str, Enum):
    APPROVE = "APPROVE"      # safe and effective: let it run automatically
    ESCALATE = "ESCALATE"    # a real trade-off or unresolved doubt: a human decides
    REJECT = "REJECT"        # breaks a rule, or does nothing useful
    UNCERTAIN = "UNCERTAIN"  # not a final answer: "I need more evidence first"


@dataclass
class VerificationResult:
    """Everything the deterministic check concluded about one action on one map.

    It records the numbers behind the decision, not just the decision, so a
    reviewer can check the reasoning and so the post-execution stage has a
    concrete prediction to compare against reality.
    """

    action: str

    # Security effect
    reachable_before: bool
    reachable_after: bool
    paths_before: int
    paths_after: int
    routes_before: int
    routes_after: int
    pct_paths_removed: float
    remaining_route: list

    # Operational impact
    disabled_services: list
    broken_services: dict
    affected_services: list
    critical_services_affected: list

    # Verdict
    policy_violations: list = field(default_factory=list)
    decision: Decision = Decision.ESCALATE
    reasons: list = field(default_factory=list)

    def to_dict(self):
        data = asdict(self)
        data["decision"] = self.decision.value
        return data

    def summary(self):
        lines = [
            f"Action: {self.action}",
            "  Security: attacker reaches target "
            f"{'YES' if self.reachable_before else 'no'} -> {'YES' if self.reachable_after else 'no'}; "
            f"paths {self.paths_before} -> {self.paths_after} ({self.pct_paths_removed}% removed); "
            f"independent routes {self.routes_before} -> {self.routes_after}",
            f"  Taken offline: {', '.join(self.disabled_services) or 'nothing'}",
        ]
        if self.broken_services:
            for service, lost in self.broken_services.items():
                lines.append(f"  Breaks: {service} (lost {'; '.join(lost)})")
        else:
            lines.append("  Breaks: nothing else")
        lines.append(f"  DECISION: {self.decision.value}")
        for reason in self.reasons:
            lines.append(f"    - {reason}")
        return "\n".join(lines)
