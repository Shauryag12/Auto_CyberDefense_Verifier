from graphs.dependency_graph import build_dependency_graph


def test_dependency_edges_point_to_what_is_depended_on(environment):
    graph = build_dependency_graph(environment)
    assert graph.has_edge("customer_site", "web_server")
    assert graph.has_edge("app_server", "database")
    assert not graph.has_edge("database", "app_server")


def test_criticality_is_stored_on_nodes(environment):
    graph = build_dependency_graph(environment)
    assert graph.nodes["database"]["criticality"] == "critical"
