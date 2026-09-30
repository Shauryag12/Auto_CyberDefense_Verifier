"""Post-execution verification: was the prediction right, and if not, why?

Checking before execution is only a prediction. Stream Security's point
applies here: you only know an action worked by checking afterwards. We go
one step further. A wrong prediction is the most valuable evidence the
system ever gets, because it points straight at the part of the map that's
wrong. So every discrepancy triggers a targeted re-scan of exactly the
hosts involved, and the map gets repaired before the next decision.
"""

from dataclasses import dataclass, field


@dataclass
class Discrepancy:
    unexpected_breaks: list = field(default_factory=list)   # broke, but we didn't predict it
    predicted_but_fine: list = field(default_factory=list)  # we predicted it breaks, it didn't
    attack_surprise: bool = False                           # attacker still got through unexpectedly
    attacker_route: list = field(default_factory=list)

    @property
    def any(self):
        return bool(self.unexpected_breaks or self.predicted_but_fine or self.attack_surprise)

    def describe(self):
        parts = []
        if self.unexpected_breaks:
            parts.append(f"unexpected outage: {', '.join(self.unexpected_breaks)}")
        if self.predicted_but_fine:
            parts.append(f"predicted outage didn't happen: {', '.join(self.predicted_but_fine)}")
        if self.attack_surprise:
            parts.append(f"attacker still reaches target via {' -> '.join(self.attacker_route)}")
        return "; ".join(parts) or "prediction matched reality"


def compare(prediction, outcome):
    """Line the prediction up against what monitoring saw."""
    predicted_broken = set(prediction.broken_services)
    actual_broken = set(outcome.broken_services)
    return Discrepancy(
        unexpected_breaks=sorted(actual_broken - predicted_broken),
        predicted_but_fine=sorted(predicted_broken - actual_broken),
        attack_surprise=outcome.attacker_reaches_target and not prediction.reachable_after,
        attacker_route=outcome.attacker_route,
    )


def learn_from(discrepancy, view, truth):
    """Repair the map using the discrepancy as a pointer to what's wrong.

    An unexpected outage tells us a service depends on something we didn't
    know about, so we re-scan that service. A predicted outage that didn't
    happen means we believe in a dependency that isn't real (or missed a
    redundant backup), so we re-scan that service too. An attacker who got
    through a route we thought was closed gets their route investigated,
    host by host.

    We re-scan hosts rather than guess the missing edge: the outage tells us
    *that* something is wrong, not exactly *what*.
    """
    hosts = list(discrepancy.unexpected_breaks) + list(discrepancy.predicted_but_fine)
    if discrepancy.attack_surprise:
        hosts += [h for h in discrepancy.attacker_route if h not in hosts]
    return [view.probe(h, truth) for h in hosts if h in view.hosts]
