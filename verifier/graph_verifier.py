"""Graph checks the verifier runs on the before/after graphs.

Dependency graph convention: edge A -> B means "A depends on B".
So if B goes down, A (and anything that depends on A) is affected.
That is why impact flows *upstream*: we look at what each service could
reach before the action and what it can still reach after.
"""

import networkx as nx


# ---------------------------------------------------------------------------
# Operational impact (dependency graph)
# ---------------------------------------------------------------------------

def get_disabled_services(original_graph, simulated_graph):
    """Hosts that are completely gone after the action (e.g. isolated)."""
    return sorted(set(original_graph.nodes) - set(simulated_graph.nodes))


def get_broken_dependencies(original_graph, simulated_graph):
    """For every surviving service, which dependencies can it no longer reach?

    Returns {service: [lost dependency, ...]}. This catches indirect impact:
    customer_site -> web_server -> app_server means isolating app_server
    breaks customer_site even though they are not directly connected.
    """
    broken = {}

    for node in simulated_graph.nodes:
        reachable_before = nx.descendants(original_graph, node)
        reachable_after = nx.descendants(simulated_graph, node)
        lost = reachable_before - reachable_after

        if lost:
            broken[node] = sorted(lost)

    return broken


def get_affected_services(original_graph, simulated_graph):
    """Every service that is either offline or has lost a dependency."""
    disabled = get_disabled_services(original_graph, simulated_graph)
    broken = get_broken_dependencies(original_graph, simulated_graph)
    return sorted(set(disabled) | set(broken))


def get_critical_services(graph, services, levels=("critical",)):
    """Filter a list of services down to the ones at the given criticality."""
    return [
        service for service in services
        if graph.nodes[service].get("criticality") in levels
    ]


# ---------------------------------------------------------------------------
# Security effect (attack graph)
# ---------------------------------------------------------------------------

def count_attack_paths(graph, start, target):
    """Number of distinct simple attack paths from start to target.

    Fine for small lab graphs. all_simple_paths grows exponentially, so for
    large graphs we'll switch to a bounded count (cutoff=) later.
    """
    if start not in graph or target not in graph:
        return 0
    return sum(1 for _ in nx.all_simple_paths(graph, start, target))


def get_security_effect(original_graph, simulated_graph, start, target):
    paths_before = count_attack_paths(original_graph, start, target)
    paths_after = count_attack_paths(simulated_graph, start, target)

    if paths_before == 0:
        pct_removed = 0.0
    else:
        pct_removed = 100.0 * (paths_before - paths_after) / paths_before

    return {
        "reachable_before": paths_before > 0,
        "reachable_after": paths_after > 0,
        "paths_before": paths_before,
        "paths_after": paths_after,
        "pct_paths_removed": round(pct_removed, 1),
    }
