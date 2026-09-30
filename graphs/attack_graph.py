"""The attack graph: where an attacker can move next.

A directed edge A -> B means "an attacker who controls A can get onto B".
Unlike dependencies there's no redundancy question here. Any single edge
is enough for the attacker, which is why an ordinary directed graph works.
"""

import networkx as nx


def build_attack_graph(environment):
    """Ground-truth attack graph: every edge is real and certain."""
    graph = nx.DiGraph()
    for host in environment.hosts:
        graph.add_node(host["id"], type=host["type"], criticality=host["criticality"])
    for edge in environment.attack_edges:
        graph.add_edge(edge["from"], edge["to"], technique=edge["technique"], confidence=1.0)
    return graph
