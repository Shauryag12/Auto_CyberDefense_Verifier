from dataclasses import dataclass
from typing import Optional


SUPPORTED_ACTIONS = ("ISOLATE_HOST", "BLOCK_CONNECTION")


@dataclass(frozen=True)
class Action:
    """A defensive action proposed by the (future) autonomous agent.

    ISOLATE_HOST      -> target is the host to cut off.
    BLOCK_CONNECTION  -> source and target describe the link to block
                         (traffic from source to target).
    """

    action_type: str
    target: str
    source: Optional[str] = None

    def __post_init__(self):
        if self.action_type not in SUPPORTED_ACTIONS:
            raise ValueError(f"Unsupported action type: {self.action_type}")

        if self.action_type == "BLOCK_CONNECTION" and self.source is None:
            raise ValueError("BLOCK_CONNECTION needs a source")

    @classmethod
    def from_dict(cls, data):
        return cls(
            action_type=data["action_type"],
            target=data["target"],
            source=data.get("source"),
        )

    def __str__(self):
        if self.action_type == "BLOCK_CONNECTION":
            return f"BLOCK_CONNECTION {self.source} -> {self.target}"
        return f"{self.action_type} {self.target}"
