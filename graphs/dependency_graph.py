import networkx as nx


def build_dependency_graph(environment):
    graph = nx.DiGraph()

    for host in environment.hosts:
        graph.add_node(
            host["id"],
            type=host["type"],
            criticality=host["criticality"]
        )

    for source, target in environment.dependencies:
        graph.add_edge(source, target)

    return graph