"""Attack-path metrics on the ground truth."""

from graphs.attack_graph import build_attack_graph
from verifier.graph_verifier import count_attack_paths, count_independent_routes


def test_path_count(environment):
    g = build_attack_graph(environment)
    # via app1, via app2, via auth, and the hidden direct jump_box -> database
    assert count_attack_paths(g, "employee_pc", "database") == 4


def test_single_chokepoint_means_one_independent_route(environment):
    # Every path starts employee_pc -> jump_box, so one cut stops them all.
    # That's exactly what the independent-route metric should reveal and the
    # raw path count hides.
    g = build_attack_graph(environment)
    assert count_independent_routes(g, "employee_pc", "database") == 1


def test_missing_node_means_zero(environment):
    g = build_attack_graph(environment)
    g.remove_node("employee_pc")
    assert count_attack_paths(g, "employee_pc", "database") == 0
    assert count_independent_routes(g, "employee_pc", "database") == 0


def test_path_count_is_capped():
    import networkx as nx
    g = nx.complete_graph(9, create_using=nx.DiGraph)   # huge number of simple paths
    assert count_attack_paths(g, 0, 8, cap=100) == 100
