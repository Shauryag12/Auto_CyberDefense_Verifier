"""Counterfactual simulation: apply an action to a *copy* of a graph.

Every check the verifier makes is a comparison between "before" and "after".
Keeping the original untouched is what makes that comparison possible, and it
means asking "what if?" can never accidentally change the map itself.
"""

from graphs.dependency_graph import ServiceGraph


def simulate_action(graph, action):
    simulated = graph.copy()

    if action.action_type == "ISOLATE_HOST":
        if isinstance(simulated, ServiceGraph):
            simulated.remove_host(action.target)
        elif action.target in simulated:
            simulated.remove_node(action.target)
        return simulated

    if action.action_type == "BLOCK_CONNECTION":
        # One firewall rule affects both graphs. Legitimate traffic and
        # attacker traffic travel over the same links, which is precisely
        # why a block can stop an attacker and break a service in one go.
        if isinstance(simulated, ServiceGraph):
            simulated.remove_link(action.source, action.target)
        elif simulated.has_edge(action.source, action.target):
            simulated.remove_edge(action.source, action.target)
        return simulated

    raise ValueError(f"No simulator for action type: {action.action_type}")
