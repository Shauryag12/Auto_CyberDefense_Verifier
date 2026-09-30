"""The measurements the verifier takes on before/after graphs.

Two questions, answered deterministically so the same map and the same action
always give the same answer (the property Voscus is built around, and the
reason no LLM sits in this path):

  1. Operational impact: which legitimate services stop working?
  2. Security effect: can the attacker still reach the target, and by how many routes?
"""

import networkx as nx


# ---------------------------------------------------------------------------
# Operational impact
# ---------------------------------------------------------------------------

def get_disabled_services(before, after):
    """Hosts the action takes offline directly (it isolated them)."""
    return sorted(set(before.nodes) - set(after.nodes))


def get_broken_services(before, after):
    """Services that were up before, are still present, but can't function now.

    Returns {service: [what it lost]} rather than just names, because a claim
    like "customer_site will break" is only useful if you can see the chain
    of reasoning behind it and challenge it.
    """
    up_before = before.available_services()
    up_after = after.available_services()

    broken = {}
    for service in sorted((up_before - up_after) & set(after.nodes)):
        reasons = [r.describe() for r in after.failed_requirements(service, up_after)]
        broken[service] = reasons or ["an upstream dependency"]
    return broken


def get_critical_services(graph_before, services):
    return [s for s in services if graph_before.criticality(s) == "critical"]


# ---------------------------------------------------------------------------
# Security effect
# ---------------------------------------------------------------------------

PATH_COUNT_CAP = 10_000


def count_attack_paths(graph, start, target, cap=PATH_COUNT_CAP):
    """Distinct routes from start to target, capped.

    The number of simple paths grows exponentially with network size, so we
    stop counting at `cap`. The cap only matters on large generated
    networks, and past that point "thousands of routes" is the useful fact
    anyway.
    """
    if start not in graph or target not in graph:
        return 0
    count = 0
    for _ in nx.all_simple_paths(graph, start, target):
        count += 1
        if count >= cap:
            break
    return count


def count_independent_routes(graph, start, target):
    """How many routes exist that share no link at all (a max-flow computation).

    This is the more meaningful security number. Ten paths that all squeeze
    through one server can be stopped with one action; three routes with
    nothing in common need three. It's also cheap on large graphs, unlike
    path counting.
    """
    if start not in graph or target not in graph or start == target:
        return 0
    if not nx.has_path(graph, start, target):
        return 0
    return nx.edge_connectivity(graph, start, target)


def get_security_effect(before, after, start, target):
    paths_before = count_attack_paths(before, start, target)
    paths_after = count_attack_paths(after, start, target)
    pct = 0.0 if paths_before == 0 else 100.0 * (paths_before - paths_after) / paths_before

    remaining_route = None
    if paths_after:
        # Show one surviving route, so a partial fix comes with a concrete
        # explanation of what the attacker can still do.
        remaining_route = nx.shortest_path(after, start, target)

    return {
        "reachable_before": paths_before > 0,
        "reachable_after": paths_after > 0,
        "paths_before": paths_before,
        "paths_after": paths_after,
        "routes_before": count_independent_routes(before, start, target),
        "routes_after": count_independent_routes(after, start, target),
        "pct_paths_removed": round(pct, 1),
        "remaining_route": remaining_route,
    }
