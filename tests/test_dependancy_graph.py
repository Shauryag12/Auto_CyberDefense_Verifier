"""Service availability, with and without redundancy."""

from graphs.dependency_graph import ServiceGraph, build_dependency_graph


def small_graph():
    g = ServiceGraph()
    for n in ("site", "web", "app1", "app2", "db"):
        g.add_node(n, criticality="critical" if n == "site" else "high")
    g.add_requirement("site", ["web"])
    g.add_requirement("web", ["app1", "app2"])   # redundant pair
    g.add_requirement("app1", ["db"])
    g.add_requirement("app2", ["db"])
    return g


def test_everything_up_initially():
    assert small_graph().available_services() == {"site", "web", "app1", "app2", "db"}


def test_losing_one_replica_breaks_nothing():
    g = small_graph()
    g.remove_host("app1")
    assert {"site", "web", "app2"} <= g.available_services()


def test_losing_both_replicas_cascades_upstream():
    g = small_graph()
    g.remove_host("app1")
    g.remove_host("app2")
    up = g.available_services()
    assert "web" not in up and "site" not in up   # two hops away, still caught


def test_losing_shared_dependency_takes_out_both_replicas():
    g = small_graph()
    g.remove_host("db")
    assert g.available_services() == set()


def test_blocking_the_only_link_breaks_the_service():
    g = small_graph()
    g.remove_link("site", "web")
    assert "site" not in g.available_services()


def test_failure_is_explained():
    g = small_graph()
    g.remove_host("app1")
    g.remove_host("app2")
    up = g.available_services()
    reasons = [r.describe() for r in g.failed_requirements("web", up)]
    assert reasons == ["one of [app1, app2]"]


def test_ground_truth_has_redundant_app_tier(environment):
    g = build_dependency_graph(environment)
    g.remove_host("app_server_1")
    assert "customer_site" in g.available_services()
