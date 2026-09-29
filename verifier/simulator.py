"""Apply a proposed action to a *copy* of a graph.

The original graph is never modified, so the verifier can always compare
"before" and "after".
"""


def simulate_isolate_host(graph, target):
    simulated_graph = graph.copy()

    if target in simulated_graph:
        simulated_graph.remove_node(target)

    return simulated_graph


def simulate_block_connection(graph, source, target):
    simulated_graph = graph.copy()

    if simulated_graph.has_edge(source, target):
        simulated_graph.remove_edge(source, target)

    return simulated_graph


def simulate_action(graph, action):
    """Dispatch on action type. Works for both the attack and dependency graph,
    because in both graphs an edge A -> B means traffic flows from A to B."""
    if action.action_type == "ISOLATE_HOST":
        return simulate_isolate_host(graph, action.target)

    if action.action_type == "BLOCK_CONNECTION":
        return simulate_block_connection(graph, action.source, action.target)

    raise ValueError(f"No simulator for action type: {action.action_type}")
