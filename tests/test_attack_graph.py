from graphs.attack_graph import build_attack_graph
from verifier.graph_verifier import count_attack_paths


def test_attack_graph_has_all_hosts(environment):
    graph = build_attack_graph(environment)
    assert set(graph.nodes) == {h["id"] for h in environment.hosts}


def test_two_attack_paths_to_database(environment):
    graph = build_attack_graph(environment)
    assert count_attack_paths(graph, "employee_pc", "database") == 2


def test_missing_node_means_zero_paths(environment):
    graph = build_attack_graph(environment)
    graph.remove_node("employee_pc")
    assert count_attack_paths(graph, "employee_pc", "database") == 0
