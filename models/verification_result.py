from dataclasses import dataclass, field, asdict
from enum import Enum


class Decision(str, Enum):
    APPROVE = "APPROVE"    # safe to execute automatically
    ESCALATE = "ESCALATE"  # real trade-off, a human should decide
    REJECT = "REJECT"      # violates policy or does nothing useful
    UNCERTAIN = "UNCERTAIN"  # not enough knowledge yet: gather evidence first


@dataclass
class VerificationResult:
    action: str

    # Security effect
    reachable_before: bool
    reachable_after: bool
    paths_before: int
    paths_after: int
    pct_paths_removed: float

    # Operational effect
    disabled_services: list
    broken_dependencies: dict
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
            "",
            "SECURITY EFFECT",
            f"  Attacker reaches target before: {self.reachable_before}",
            f"  Attacker reaches target after:  {self.reachable_after}",
            f"  Attack paths: {self.paths_before} -> {self.paths_after}"
            f" ({self.pct_paths_removed}% removed)",
            "",
            "OPERATIONAL EFFECT",
            f"  Disabled: {', '.join(self.disabled_services) or 'none'}",
        ]

        if self.broken_dependencies:
            lines.append("  Lost dependencies:")
            for service, lost in self.broken_dependencies.items():
                lines.append(f"    {service} can no longer reach {', '.join(lost)}")
        else:
            lines.append("  Lost dependencies: none")

        lines.append(
            "  Critical services affected: "
            f"{', '.join(self.critical_services_affected) or 'none'}"
        )

        lines += ["", f"DECISION: {self.decision.value}"]
        for reason in self.reasons:
            lines.append(f"  - {reason}")

        return "\n".join(lines)
