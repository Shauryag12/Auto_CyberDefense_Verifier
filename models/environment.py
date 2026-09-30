"""Ground truth: the real network.

In a real deployment this file wouldn't exist, because nobody has a perfect
map of their own network. We keep one here so we can measure how wrong each
verifier is, and so a simulated re-scan has something true to reveal.
"""

import copy
import json
from dataclasses import dataclass


@dataclass(frozen=True)
class Requirement:
    """One thing a service needs in order to stay up.

    `alternatives` holds every host that can satisfy the requirement. With
    one entry it's a hard dependency. With several it's redundancy: the
    service survives as long as any one of them is still up. Modelling it
    this way matters because the most common false alarm in impact analysis
    is flagging an outage for a service that simply fails over to a replica.
    """

    service: str
    alternatives: tuple

    @property
    def is_redundant(self):
        return len(self.alternatives) > 1

    def describe(self):
        if self.is_redundant:
            return f"{self.service} needs one of [{', '.join(self.alternatives)}]"
        return f"{self.service} needs {self.alternatives[0]}"


def parse_requirement(entry):
    """Accept either the short form ["a", "b"] or the long form with
    needs / needs_one_of, so simple hard dependencies stay easy to write."""
    if isinstance(entry, list):
        service, target = entry
        return Requirement(service, (target,))

    service = entry["service"]
    if "needs_one_of" in entry:
        alternatives = entry["needs_one_of"]
    else:
        alternatives = entry["needs"]
    # Sorting gives every requirement one canonical form, so the same
    # relationship reported by two sources is recognised as the same thing.
    return Requirement(service, tuple(sorted(alternatives)))


class Environment:
    def __init__(self, file_path):
        with open(file_path, "r") as file:
            data = json.load(file)

        self.hosts = data["hosts"]
        self.requirements = [parse_requirement(e) for e in data["dependencies"]]
        self.attack_edges = [
            {"from": e["from"], "to": e["to"], "technique": e.get("technique", e.get("kind", ""))}
            if isinstance(e, dict) else {"from": e[0], "to": e[1], "technique": ""}
            for e in data["attack_paths"]
        ]
        self.attacker_start = data["attacker_start"]
        self.attack_target = data["attack_target"]

        self._validate()

    def with_attacker(self, start):
        """The same network with the attacker somewhere else.

        Incidents start in different places, and a verifier that only works
        for one foothold hasn't been tested. The network itself is shared,
        not copied, because only the starting point differs.
        """
        if start not in self.host_ids:
            raise ValueError(f"Unknown foothold: {start}")
        clone = copy.copy(self)
        clone.attacker_start = start
        return clone

    @property
    def host_ids(self):
        return {host["id"] for host in self.hosts}

    def criticality(self, host_id):
        for host in self.hosts:
            if host["id"] == host_id:
                return host["criticality"]
        raise KeyError(host_id)

    def _validate(self):
        # A typo in a host name would silently create a relationship to
        # nothing, and the verifier would happily reason about it. Failing
        # loudly here is much cheaper than debugging a wrong verdict later.
        known = self.host_ids

        for req in self.requirements:
            for node in (req.service, *req.alternatives):
                if node not in known:
                    raise ValueError(f"Dependency references unknown host: {node}")

        for edge in self.attack_edges:
            for node in (edge["from"], edge["to"]):
                if node not in known:
                    raise ValueError(f"Attack edge references unknown host: {node}")

        for node in (self.attacker_start, self.attack_target):
            if node not in known:
                raise ValueError(f"Unknown attacker start/target: {node}")
