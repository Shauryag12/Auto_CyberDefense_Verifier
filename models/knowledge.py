"""The verifier's partial, possibly stale picture of the network.

Ground truth (models/environment.py) is the real network. KnowledgeView is
what monitoring has actually observed:

  * some dependencies are missing entirely (never observed),
  * each observed dependency has a confidence and an age,
  * each host has a coverage score: how much of its traffic we can see.

Assumption for now: the host inventory is complete (we know every host
exists) and the attack graph is known. Only dependencies are uncertain.
"""

import json

import networkx as nx


class KnowledgeView:
    def __init__(self, environment, half_life_days=30):
        self.environment = environment
        self.half_life_days = half_life_days

        # node -> {"coverage": float, "last_scanned_days": float}
        self.hosts = {
            host["id"]: {"coverage": 1.0, "last_scanned_days": 0}
            for host in environment.hosts
        }

        # (source, target) -> {"confidence": float, "last_seen_days": float}
        self.edges = {}

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    @classmethod
    def from_file(cls, environment, file_path):
        with open(file_path, "r") as file:
            data = json.load(file)

        view = cls(environment, data.get("half_life_days", 30))

        for host_id, info in data.get("hosts", {}).items():
            if host_id not in view.hosts:
                raise ValueError(f"View references unknown host: {host_id}")
            view.hosts[host_id].update(info)

        for entry in data.get("dependencies", []):
            source, target = entry["edge"]
            view.edges[(source, target)] = {
                "confidence": entry.get("confidence", 1.0),
                "last_seen_days": entry.get("last_seen_days", 0),
            }

        return view

    def copy(self):
        clone = KnowledgeView(self.environment, self.half_life_days)
        clone.hosts = {k: dict(v) for k, v in self.hosts.items()}
        clone.edges = {k: dict(v) for k, v in self.edges.items()}
        return clone

    # ------------------------------------------------------------------
    # Confidence math
    # ------------------------------------------------------------------

    def _freshness(self, age_days):
        """1.0 when just observed, 0.5 after one half-life, 0.25 after two..."""
        return 0.5 ** (age_days / self.half_life_days)

    def edge_confidence(self, edge):
        info = self.edges[edge]
        return info["confidence"] * self._freshness(info["last_seen_days"])

    def host_coverage(self, node):
        info = self.hosts[node]
        return info["coverage"] * self._freshness(info["last_scanned_days"])

    # ------------------------------------------------------------------
    # Graphs for each impact tier
    # ------------------------------------------------------------------

    def _base_graph(self):
        graph = nx.DiGraph()
        for host in self.environment.hosts:
            graph.add_node(
                host["id"],
                type=host["type"],
                criticality=host["criticality"],
            )
        return graph

    def known_graph(self, threshold):
        """Only edges we are confident about."""
        graph = self._base_graph()
        for edge in self.edges:
            if self.edge_confidence(edge) >= threshold:
                graph.add_edge(*edge, confidence=self.edge_confidence(edge))
        return graph

    def possible_graph(self):
        """Every edge we have ever observed, however stale."""
        graph = self._base_graph()
        for edge in self.edges:
            graph.add_edge(*edge, confidence=self.edge_confidence(edge))
        return graph

    # ------------------------------------------------------------------
    # Evidence gathering
    # ------------------------------------------------------------------

    def probe(self, node, true_dependency_graph):
        """Re-scan one host. Simulated by reading ground truth for that host.

        After a probe every dependency touching `node` is known exactly:
        missing edges are added, edges that no longer exist are dropped.
        Returns (added_edges, removed_edges).
        """
        true_edges = set(true_dependency_graph.in_edges(node)) | set(
            true_dependency_graph.out_edges(node)
        )
        observed_edges = {e for e in self.edges if node in e}

        added = sorted(true_edges - observed_edges)
        removed = sorted(observed_edges - true_edges)

        for edge in removed:
            del self.edges[edge]
        for edge in true_edges:
            self.edges[edge] = {"confidence": 1.0, "last_seen_days": 0}

        self.hosts[node] = {"coverage": 1.0, "last_scanned_days": 0}
        return added, removed
