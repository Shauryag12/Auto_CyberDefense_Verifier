"""The service dependency graph, with redundancy.

We don't use a plain NetworkX graph here because "A needs B" edges can't
express "A needs B *or* C". Treating every edge as mandatory makes the
verifier cry wolf whenever a replica is taken offline, and a verifier that
cries wolf gets ignored. So services and their requirements are stored
explicitly, and "is this service up?" is worked out from them.
"""

from dataclasses import dataclass


@dataclass
class GraphRequirement:
    service: str
    alternatives: list
    confidence: float = 1.0

    def describe(self):
        if len(self.alternatives) > 1:
            return f"one of [{', '.join(self.alternatives)}]"
        if not self.alternatives:
            return "a connection that was cut"
        return self.alternatives[0]


class ServiceGraph:
    def __init__(self):
        self.nodes = {}          # host id -> attributes (type, criticality)
        self.requirements = []   # list of GraphRequirement

    # ------------------------------------------------------------------
    # Building / copying
    # ------------------------------------------------------------------

    def add_node(self, host_id, **attrs):
        self.nodes[host_id] = attrs

    def add_requirement(self, service, alternatives, confidence=1.0):
        self.requirements.append(
            GraphRequirement(service, list(alternatives), confidence)
        )

    def copy(self):
        clone = ServiceGraph()
        clone.nodes = {k: dict(v) for k, v in self.nodes.items()}
        clone.requirements = [
            GraphRequirement(r.service, list(r.alternatives), r.confidence)
            for r in self.requirements
        ]
        return clone

    def __contains__(self, host_id):
        return host_id in self.nodes

    def criticality(self, host_id):
        return self.nodes[host_id].get("criticality")

    # ------------------------------------------------------------------
    # Changes an action can make
    # ------------------------------------------------------------------

    def remove_host(self, host_id):
        # Requirements that point at the host stay in place. Their
        # alternatives just stop being satisfiable, which is exactly what
        # happens in reality: the dependency still exists, its provider is gone.
        self.nodes.pop(host_id, None)
        self.requirements = [r for r in self.requirements if r.service != host_id]

    def remove_link(self, source, target):
        # Blocking source -> target removes target as an option for source
        # but keeps the requirement. If target was the only option, the
        # requirement is now impossible to meet and source goes down.
        for req in self.requirements:
            if req.service == source and target in req.alternatives:
                req.alternatives = [a for a in req.alternatives if a != target]

    def has_link(self, source, target):
        return any(
            r.service == source and target in r.alternatives for r in self.requirements
        )

    # ------------------------------------------------------------------
    # Availability
    # ------------------------------------------------------------------

    def available_services(self):
        """Which services are still up, given what's been removed.

        Start by assuming everything present is up, then repeatedly knock out
        any service with a requirement none of whose alternatives are up.
        Repeat until nothing changes. This handles chains of any length
        (customer_site -> web_server -> app servers -> database) and
        redundancy (a service survives if any alternative survives) in the
        same loop, which is why it replaced the old reachability check.
        """
        up = set(self.nodes)
        changed = True
        while changed:
            changed = False
            for req in self.requirements:
                if req.service in up and not any(a in up for a in req.alternatives):
                    up.discard(req.service)
                    changed = True
        return up

    def failed_requirements(self, service, up):
        """Explain *why* a service is down, so a human can check the reasoning
        instead of taking a list of names on faith."""
        return [
            r for r in self.requirements
            if r.service == service and not any(a in up for a in r.alternatives)
        ]

    def requirements_touching(self, host_id):
        return [
            r for r in self.requirements
            if r.service == host_id or host_id in r.alternatives
        ]


def build_dependency_graph(environment):
    """Ground-truth service graph: every requirement is certain."""
    graph = ServiceGraph()
    for host in environment.hosts:
        graph.add_node(host["id"], type=host["type"], criticality=host["criticality"])
    for req in environment.requirements:
        graph.add_requirement(req.service, req.alternatives)
    return graph
