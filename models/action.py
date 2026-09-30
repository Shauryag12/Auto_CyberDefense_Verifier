from dataclasses import dataclass
from typing import Optional


SUPPORTED_ACTIONS = ("ISOLATE_HOST", "BLOCK_CONNECTION")


@dataclass(frozen=True)
class Action:
    """A response proposed by the autonomous agent.

    ISOLATE_HOST      cut a host off entirely (the target)
    BLOCK_CONNECTION  block traffic from source to target, like one firewall rule

    It's frozen so an action can't be quietly modified between the moment it's
    verified and the moment it's executed. Otherwise we'd have verified one
    action and run a different one.
    """

    action_type: str
    target: str
    source: Optional[str] = None

    def __post_init__(self):
        # Reject malformed actions here, not deep inside the simulator,
        # so a bad proposal fails fast with a clear message.
        if self.action_type not in SUPPORTED_ACTIONS:
            raise ValueError(f"Unsupported action type: {self.action_type}")
        if self.action_type == "BLOCK_CONNECTION" and self.source is None:
            raise ValueError("BLOCK_CONNECTION needs a source")

    @classmethod
    def from_dict(cls, data):
        return cls(action_type=data["action_type"], target=data["target"],
                   source=data.get("source"))

    def __str__(self):
        if self.action_type == "BLOCK_CONNECTION":
            return f"BLOCK_CONNECTION {self.source} -> {self.target}"
        return f"{self.action_type} {self.target}"
