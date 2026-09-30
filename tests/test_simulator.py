"""Counterfactual simulation must never touch the original graph."""

from graphs.attack_graph import build_attack_graph
from graphs.dependency_graph import build_dependency_graph
from models.action import Action
from verifier.simulator import simulate_action


def test_isolate_leaves_original_untouched(environment):
    graph = build_attack_graph(environment)
    simulated = simulate_action(graph, Action("ISOLATE_HOST", "web_server"))
    assert "web_server" not in simulated
    assert "web_server" in graph


def test_block_removes_only_that_attack_edge(environment):
    graph = build_attack_graph(environment)
    simulated = simulate_action(graph, Action("BLOCK_CONNECTION", "web_server", source="jump_box"))
    assert graph.has_edge("jump_box", "web_server")
    assert not simulated.has_edge("jump_box", "web_server")
    assert simulated.has_edge("jump_box", "database")
    assert set(simulated.nodes) == set(graph.nodes)


def test_block_removes_one_alternative_not_the_requirement(environment):
    deps = build_dependency_graph(environment)
    simulated = simulate_action(deps, Action("BLOCK_CONNECTION", "app_server_1", source="web_server"))
    assert deps.has_link("web_server", "app_server_1")
    assert not simulated.has_link("web_server", "app_server_1")
    assert "web_server" in simulated.available_services()   # still has app_server_2


def test_block_nonexistent_is_noop(environment):
    graph = build_attack_graph(environment)
    simulated = simulate_action(graph, Action("BLOCK_CONNECTION", "database", source="customer_site"))
    assert set(simulated.edges) == set(graph.edges)
