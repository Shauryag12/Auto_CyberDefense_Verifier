"""Carrying out an approved action and observing what really happened.

This is a simulated stand-in for the real thing. In the Docker lab it'll be
replaced by something that actually edits firewall rules and stops
containers, then watches health checks and traffic. Anything with the same
three methods (execute, observe, rollback) can be plugged into the gateway
without changing the verifier.
"""

from dataclasses import dataclass

import networkx as nx

from graphs.attack_graph import build_attack_graph
from graphs.dependency_graph import build_dependency_graph
from verifier.graph_verifier import get_broken_services, get_disabled_services
from verifier.simulator import simulate_action


@dataclass
class Outcome:
    """What monitoring reports after an action ran."""
    disabled_services: list
    broken_services: list
    attacker_reaches_target: bool
    attacker_route: list          # the route the attacker was seen using, if any


class SimulatedExecutor:
    def __init__(self, environment):
        self.env = environment
        # The executor owns the *real* state of the network. It changes as
        # actions are carried out, just as production would.
        self.deps = build_dependency_graph(environment)
        self.attack = build_attack_graph(environment)
        self._undo_stack = []

    def execute(self, action):
        before = (self.deps, self.attack)
        self._undo_stack.append((action, before))
        self.deps = simulate_action(self.deps, action)
        self.attack = simulate_action(self.attack, action)
        return self._observe(before)

    def rollback(self, action):
        # Undo only the most recent action, and only if it's the one we were
        # asked to undo. Rolling back something else by mistake would be worse
        # than the original problem.
        if self._undo_stack and self._undo_stack[-1][0] == action:
            _, (self.deps, self.attack) = self._undo_stack.pop()
            return True
        return False

    def _observe(self, before):
        deps_before, _ = before
        start, target = self.env.attacker_start, self.env.attack_target
        reaches = start in self.attack and target in self.attack and nx.has_path(self.attack, start, target)
        return Outcome(
            disabled_services=get_disabled_services(deps_before, self.deps),
            broken_services=sorted(get_broken_services(deps_before, self.deps)),
            attacker_reaches_target=reaches,
            attacker_route=nx.shortest_path(self.attack, start, target) if reaches else [],
        )
