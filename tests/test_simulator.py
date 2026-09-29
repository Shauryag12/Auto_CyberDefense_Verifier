from graphs.attack_graph import build_attack_graph
from models.action import Action
from verifier.simulator import simulate_action


def test_isolate_removes_node_without_touching_original(environment):
    graph = build_attack_graph(environment)
    simulated = simulate_action(graph, Action("ISOLATE_HOST", "app_server"))

    assert "app_server" not in simulated
    assert "app_server" in graph  # original untouched


def test_block_connection_removes_only_that_edge(environment):
    graph = build_attack_graph(environment)
    action = Action("BLOCK_CONNECTION", "web_server", source="employee_pc")
    simulated = simulate_action(graph, action)

    assert not simulated.has_edge("employee_pc", "web_server")
    assert simulated.has_edge("web_server", "app_server")
    assert set(simulated.nodes) == set(graph.nodes)


def test_block_nonexistent_edge_is_noop(environment):
    graph = build_attack_graph(environment)
    action = Action("BLOCK_CONNECTION", "database", source="customer_site")
    simulated = simulate_action(graph, action)

    assert set(simulated.edges) == set(graph.edges)
