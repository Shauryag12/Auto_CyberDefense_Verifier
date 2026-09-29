import networkx as nx


def build_attack_graph(environment):
    graph = nx.DiGraph()

    for host in environment.hosts:
        graph.add_node(
            host["id"],
            type=host["type"],
            criticality=host["criticality"]
        )

    for source, target in environment.attack_paths:
        graph.add_edge(source, target)

    return graph