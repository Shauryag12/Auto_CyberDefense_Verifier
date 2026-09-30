"""The verifier's knowledge of the network: a set of claims backed by evidence.

The central idea of this project is that the verifier's map is never the
network itself. Every relationship it believes in came from somewhere (a
flow log, a CMDB entry, a vulnerability scan) at some point in time, and
those sources disagree, go stale, and miss things. So instead of storing
"web_server needs dns", we store "flow logs saw web_server talking to dns
one day ago", and work out how much to believe it.

Three kinds of doubt are tracked separately, because they call for
different reactions:

  * weak evidence    - a claim exists but its support is thin or old
  * conflicting data - one source says yes, another says no
  * blind spots      - a host we barely monitor, where relationships may
                       exist that nobody has ever observed

That last one is the easiest to forget and the most dangerous, since an
empty region on the map looks exactly like a region with nothing in it.
"""

import json
from dataclasses import dataclass, field

import networkx as nx

from graphs.dependency_graph import ServiceGraph
from models.environment import parse_requirement
from verifier.simulator import simulate_action


# Evidence labels, borrowed from how D3 Morpheus grades findings. Giving
# every piece of evidence a plain-language grade makes the verdict auditable:
# an analyst can see at a glance which parts are solid and which are guesses.
CONFIRMED = "CONFIRMED"   # strong, fresh, direct evidence
INFERRED = "INFERRED"     # some support, but weak, old or indirect
CONFLICT = "CONFLICT"     # sources actively disagree
GAP = "GAP"               # a host we can't see well enough to rule things out


@dataclass
class Observation:
    source: str
    last_seen_days: float
    observed: bool = True   # False = "we looked and saw nothing"


@dataclass
class Claim:
    """One relationship the verifier has heard about, plus all the evidence for and against it."""
    kind: str                        # "dependency" or "attack"
    key: tuple                       # (service, alternatives) or (from, to)
    observations: list = field(default_factory=list)
    technique: str = ""
    note: str = ""

    def touches(self, host):
        if self.kind == "dependency":
            service, alternatives = self.key
            return host == service or host in alternatives
        return host in self.key

    def describe(self):
        if self.kind == "dependency":
            service, alternatives = self.key
            if len(alternatives) > 1:
                return f"{service} needs one of [{', '.join(alternatives)}]"
            return f"{service} needs {alternatives[0]}"
        return f"attacker {self.key[0]} -> {self.key[1]}"


class KnowledgeView:
    def __init__(self, environment, sources, half_life_days=30, rare_cycle_days=30):
        self.environment = environment      # used only for the host inventory
        self.sources = dict(sources)
        self.half_life_days = half_life_days
        # The slowest regular activity we need to be able to rule out
        # (month-end jobs by default). See host_coverage for why it matters.
        self.rare_cycle_days = rare_cycle_days
        self.hosts = {
            host["id"]: {"coverage": 1.0, "last_scanned_days": 0}
            for host in environment.hosts
        }
        self.claims = {}                    # (kind, key) -> Claim
        self.executed_actions = []          # actions that really happened

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    @classmethod
    def from_file(cls, environment, file_path):
        with open(file_path, "r") as file:
            data = json.load(file)

        view = cls(environment, data.get("sources", {}), data.get("half_life_days", 30),
                   data.get("rare_cycle_days", 30))

        for host_id, info in data.get("hosts", {}).items():
            if host_id not in view.hosts:
                raise ValueError(f"View references unknown host: {host_id}")
            view.hosts[host_id].update(info)

        for entry in data.get("dependencies", []):
            req = parse_requirement(entry)
            claim = view._claim("dependency", (req.service, req.alternatives))
            claim.note = entry.get("note", "")
            for obs in entry.get("evidence", []):
                claim.observations.append(Observation(
                    obs["source"], obs.get("last_seen_days", 0), obs.get("observed", True)
                ))

        for entry in data.get("attack_paths", []):
            claim = view._claim("attack", (entry["from"], entry["to"]))
            claim.technique = entry.get("technique", entry.get("kind", ""))
            for obs in entry.get("evidence", []):
                claim.observations.append(Observation(
                    obs["source"], obs.get("last_seen_days", 0), obs.get("observed", True)
                ))

        return view

    def _claim(self, kind, key):
        if (kind, key) not in self.claims:
            self.claims[(kind, key)] = Claim(kind, key)
        return self.claims[(kind, key)]

    def copy(self):
        clone = KnowledgeView(self.environment, self.sources, self.half_life_days,
                              self.rare_cycle_days)
        clone.hosts = {k: dict(v) for k, v in self.hosts.items()}
        clone.claims = {
            k: Claim(c.kind, c.key, [Observation(o.source, o.last_seen_days, o.observed)
                                      for o in c.observations], c.technique, c.note)
            for k, c in self.claims.items()
        }
        clone.executed_actions = list(self.executed_actions)
        return clone

    # ------------------------------------------------------------------
    # How much to believe things
    # ------------------------------------------------------------------

    def freshness(self, age_days):
        # Halve our trust every half-life. Networks change constantly, so an
        # observation from two months ago says much less about today than one
        # from this morning. An exponential is the simplest curve that never
        # reaches zero: old evidence is weak, but it isn't worthless.
        return 0.5 ** (age_days / self.half_life_days)

    def observation_weight(self, obs):
        reliability = self.sources.get(obs.source, 0.5)
        return reliability * self.freshness(obs.last_seen_days)

    def claim_support(self, claim):
        """Return (evidence for, evidence against), each between 0 and 1.

        Independent sources are combined with a noisy-OR: the claim is
        unsupported only if every source is wrong. Two mediocre sources that
        agree are more convincing than either alone, which matches how an
        analyst reasons.
        """
        doubt_for, doubt_against = 1.0, 1.0
        for obs in claim.observations:
            w = self.observation_weight(obs)
            if obs.observed:
                doubt_for *= (1 - w)
            else:
                doubt_against *= (1 - w)
        return 1 - doubt_for, 1 - doubt_against

    def claim_confidence(self, claim):
        # Evidence against the claim discounts the evidence for it. A strong
        # "we looked and saw nothing" should seriously dent a stale CMDB entry.
        support, against = self.claim_support(claim)
        return support * (1 - against)

    def claim_label(self, claim, threshold):
        support, against = self.claim_support(claim)
        if support >= 0.5 and against >= 0.5:
            return CONFLICT
        return CONFIRMED if self.claim_confidence(claim) >= threshold else INFERRED

    def host_coverage(self, host):
        """How well we can see this host, from 0 to 1. Three factors multiply:

        breadth    what share of its traffic reaches our logs at all
        freshness  how recently that picture was refreshed
        history    whether our logs go back far enough to have caught its
                   slowest regular activity

        The last one is easy to miss. A host can be well monitored and still
        hide a monthly job if we only keep 14 days of logs. Seeing nothing
        for two weeks says nothing about month end. Treating that silence as
        proof is the classic blind spot of traffic-based dependency discovery
        (Orion, OSDI 2008, reports exactly this for infrequent services).
        """
        info = self.hosts[host]
        history = info.get("history_days")
        temporal = 1.0 if history is None else min(1.0, history / self.rare_cycle_days)
        return info["coverage"] * self.freshness(info["last_scanned_days"]) * temporal

    def is_gap(self, host, coverage_threshold):
        return self.host_coverage(host) < coverage_threshold

    # ------------------------------------------------------------------
    # Turning claims into graphs
    # ------------------------------------------------------------------

    def dependency_graph(self, min_confidence=0.0):
        """Service graph containing every dependency believed at least this much.

        min_confidence = known-edge threshold -> the "known" picture
        min_confidence = 0                    -> every claim with any support
        """
        graph = ServiceGraph()
        for host in self.environment.hosts:
            graph.add_node(host["id"], type=host["type"], criticality=host["criticality"])
        for claim in self._claims_of("dependency"):
            support, _ = self.claim_support(claim)
            conf = self.claim_confidence(claim)
            if support > 0 and conf >= min_confidence:
                service, alternatives = claim.key
                graph.add_requirement(service, alternatives, confidence=conf)
        return self._apply_history(graph)

    def attack_graph(self, min_confidence=0.0):
        graph = nx.DiGraph()
        for host in self.environment.hosts:
            graph.add_node(host["id"], type=host["type"], criticality=host["criticality"])
        for claim in self._claims_of("attack"):
            support, _ = self.claim_support(claim)
            conf = self.claim_confidence(claim)
            if support > 0 and conf >= min_confidence:
                graph.add_edge(*claim.key, technique=claim.technique, confidence=conf)
        return self._apply_history(graph)

    def _apply_history(self, graph):
        # If we already isolated a host last hour, the map had better reflect
        # it, or the verifier would keep reasoning about a network that no
        # longer exists.
        for action in self.executed_actions:
            graph = simulate_action(graph, action)
        return graph

    def _claims_of(self, kind):
        return [c for c in self.claims.values() if c.kind == kind]

    def claims_touching(self, hosts):
        return [c for c in self.claims.values() if any(c.touches(h) for h in hosts)]

    # ------------------------------------------------------------------
    # Learning
    # ------------------------------------------------------------------

    def probe(self, host, truth):
        """Re-scan one host and replace everything we believed about it.

        Simulated by reading the ground truth for this host only. In a real
        deployment this would be a targeted query: pull fresh flow logs, ask
        the EDR agent, or run an authenticated scan. The point is that it's
        narrow and cheap compared with re-mapping the whole network, which is
        why the verifier can afford to do it before deciding.

        Returns what changed, so the verdict can say what it learned.
        """
        found, dropped = [], []

        true_deps = {
            ("dependency", (r.service, r.alternatives))
            for r in truth.requirements if r.service == host or host in r.alternatives
        }
        true_attacks = {
            ("attack", (e["from"], e["to"]))
            for e in truth.attack_edges if host in (e["from"], e["to"])
        }
        techniques = {(e["from"], e["to"]): e["technique"] for e in truth.attack_edges}

        # Anything we believed about this host that the scan doesn't confirm
        # was stale or wrong, so drop it rather than let it keep voting.
        for key in list(self.claims):
            claim = self.claims[key]
            if claim.touches(host) and key not in (true_deps | true_attacks):
                dropped.append(claim.describe())
                del self.claims[key]

        for kind, key in sorted(true_deps | true_attacks):
            is_new = (kind, key) not in self.claims
            claim = self._claim(kind, key)
            if kind == "attack":
                claim.technique = techniques.get(key, claim.technique)
            # Replace old evidence rather than add to it: a fresh, direct
            # scan supersedes whatever we had, including contradictions.
            claim.observations = [Observation("active_probe", 0, True)]
            if is_new:
                found.append(claim.describe())

        # A targeted re-scan looks at the host's full configuration and
        # scheduled activity, not just recent traffic, so after it we can
        # also rule out slow cycles.
        self.hosts[host] = {"coverage": 1.0, "last_scanned_days": 0,
                            "history_days": self.rare_cycle_days}
        return {"host": host, "found": found, "dropped": dropped}

    def record_executed(self, action):
        self.executed_actions.append(action)

    def forget_executed(self, action):
        # Called on rollback: the action was undone, so the map shouldn't
        # keep pretending it happened.
        if action in self.executed_actions:
            self.executed_actions.remove(action)
