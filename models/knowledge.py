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
        self.host_types = {host["id"]: host.get("type", "") for host in environment.hosts}
        # Tally of re-scans on hosts the map claimed to see well, and how many
        # of those turned up something the map was missing. See miss_rate().
        self.audits = {"trusted_scans": 0, "surprises": 0}
        self._peer_cache = {}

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
        clone.audits = dict(self.audits)
        clone.scan_recall, clone.scan_rng = self.scan_recall, self.scan_rng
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
    # Doubt that coverage can't see
    # ------------------------------------------------------------------
    #
    # Coverage only answers "how well are we watching this host?". It can't
    # tell when a well-watched host is still missing something, for example
    # because a log pipeline silently dropped events, a CMDB import failed,
    # or an agent was misconfigured. The first experiment showed exactly
    # this: when relationships went missing on well-monitored hosts, the
    # verifier felt sure and almost never re-scanned. The two checks below
    # give it ways to notice.

    def _signatures(self, host):
        """The relationships a host takes part in, written so that hosts with
        the same job produce the same entries. Two web servers in one pool
        should both 'need dns' and both be 'in the pool storefront uses'."""
        sigs = set()
        for claim in self.claims.values():
            if self.claim_support(claim)[0] <= 0 or not claim.touches(host):
                continue
            if claim.kind == "dependency":
                service, alternatives = claim.key
                if service == host:
                    sigs.add(("needs", alternatives))
                else:
                    sigs.add(("serves", service))
            else:
                src, dst = claim.key
                if src == host:
                    sigs.add(("reaches", self.host_types.get(dst, ""), dst if dst == self.environment.attack_target else ""))
                else:
                    sigs.add(("reached_from", self.host_types.get(src, ""), ""))
        return sigs

    def peer_completeness(self, host):
        """How complete this host's map looks next to hosts with the same job.

        Hosts of one type usually do the same things: every web server in a
        pool needs DNS, every app server talks to the database. If most of a
        host's peers have a relationship and this host doesn't, the most
        likely explanation is that we missed it, not that the host is
        different. Security teams use the same idea (peer-group baselining)
        to spot unusual accounts.

        Returns 1.0 when nothing looks missing. Each relationship that peers
        share but this host lacks pulls it down by how strongly peers agree,
        discounted when there are few peers, since one peer is weak evidence
        of what's normal.
        """
        if host in self._peer_cache:
            return self._peer_cache[host]
        result = 1.0
        mine = self._signatures(host)
        if not self.is_fresh(host) and mine:
            # Peers are hosts of the same type that mostly do what this host
            # does. Type alone is too coarse: a jump box and a web server are
            # both "servers" but do completely different jobs.
            htype = self.host_types.get(host, "")
            peers = []
            for h, t in self.host_types.items():
                if t != htype or h == host:
                    continue
                theirs = self._signatures(h)
                if len(mine & theirs) / len(mine) >= 0.5:
                    peers.append(theirs)
            n = len(peers)
            counts = {}
            for theirs in peers:
                for sig in theirs:
                    counts[sig] = counts.get(sig, 0) + 1
            for sig, k in counts.items():
                # A peer's 'needs [this host]' isn't something this host should share.
                if sig[0] == "needs" and host in sig[1]:
                    continue
                share = k / n
                if sig not in mine and share >= 0.6:
                    result *= 1 - share * n / (n + 2)
        self._peer_cache[host] = result
        return result

    def is_fresh(self, host):
        """True right after a targeted re-scan: we've just looked at
        everything on this host, so neither peer comparison nor the map's
        track record says anything we don't already know."""
        return self.hosts.get(host, {}).get("verified", False)

    PRIOR_HITS, PRIOR_MISSES = 1, 9   # expect about 1 in 10 hosts to hide something

    def miss_rate(self):
        """How often a host the map claimed to see well turned out, on a fresh
        scan, to be hiding something. A Beta estimate: starts at the prior
        (about 10%) and moves with every re-scan of a trusted host. If the map
        keeps being wrong about hosts it claims to know, the verifier should
        trust all of it less."""
        a = self.PRIOR_HITS + self.audits["surprises"]
        b = self.PRIOR_MISSES + self.audits["trusted_scans"] - self.audits["surprises"]
        return a / (a + b)

    def track_record(self):
        """How much to scale trust by, from 1.0 down: the map's learned miss
        rate compared with what we expected before any evidence. Before the
        first audit this is exactly 1, so the prior alone never changes a
        decision; only surprises do."""
        prior = self.PRIOR_HITS / (self.PRIOR_HITS + self.PRIOR_MISSES)
        return min(1.0, (1 - self.miss_rate()) / (1 - prior))

    def record_audit(self, was_trusted, found_something):
        if was_trusted:
            self.audits["trusted_scans"] += 1
            if found_something:
                self.audits["surprises"] += 1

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

    # How good targeted re-scans are. recall = the chance a re-scan finds any
    # one relationship that really exists. 1.0 is the perfect scanner the
    # first experiments assumed; set_scanner() makes it realistic.
    scan_recall = 1.0
    scan_rng = None

    def set_scanner(self, recall, rng):
        self.scan_recall, self.scan_rng = recall, rng

    def probe(self, host, truth):
        """Re-scan one host and update everything we believed about it.

        Simulated from the ground truth for this host only. In a real
        deployment this would be a targeted query: pull fresh flow logs, ask
        the EDR agent, or run an authenticated scan. It's narrow and cheap
        compared with re-mapping the whole network, which is why the
        verifier can afford to do it before deciding.

        A real scan misses things. Each true relationship is found with
        probability `scan_recall`, and anything the scan doesn't find gets a
        "looked and saw nothing" observation, weighted by how often the
        scanner would have seen it if it were there. With a perfect scanner
        that silence is proof, so the claim is simply dropped.

        Returns what changed, so the verdict can say what it learned.
        """
        found, dropped = [], []
        self._peer_cache = {}   # claims are about to change
        recall = self.scan_recall

        true_deps = {
            ("dependency", (r.service, r.alternatives))
            for r in truth.requirements if r.service == host or host in r.alternatives
        }
        true_attacks = {
            ("attack", (e["from"], e["to"]))
            for e in truth.attack_edges if host in (e["from"], e["to"])
        }
        techniques = {(e["from"], e["to"]): e["technique"] for e in truth.attack_edges}
        seen = {k for k in sorted(true_deps | true_attacks)
                if recall >= 1.0 or self.scan_rng.random() < recall}

        # Anything we believed about this host that the scan didn't see.
        self.sources.setdefault("active_probe_miss", recall)
        for key in list(self.claims):
            claim = self.claims[key]
            if claim.touches(host) and key not in seen:
                if recall >= 1.0:
                    dropped.append(claim.describe())
                    del self.claims[key]
                else:
                    claim.observations.append(Observation("active_probe_miss", 0, False))

        for kind, key in sorted(seen):
            is_new = (kind, key) not in self.claims
            claim = self._claim(kind, key)
            if kind == "attack":
                claim.technique = techniques.get(key, claim.technique)
            # Replace old evidence rather than add to it: a fresh, direct
            # sighting supersedes whatever we had, including contradictions.
            claim.observations = [Observation("active_probe", 0, True)]
            if is_new:
                found.append(claim.describe())

        # A targeted re-scan looks at the host's full configuration and
        # scheduled activity, not just recent traffic, so after it we can
        # also rule out slow cycles. How much we can rule out is capped by
        # how good the scanner is.
        self.hosts[host] = {"coverage": recall, "last_scanned_days": 0,
                            "history_days": self.rare_cycle_days, "verified": True}
        return {"host": host, "found": found, "dropped": dropped}

    def record_executed(self, action):
        self.executed_actions.append(action)

    def forget_executed(self, action):
        # Called on rollback: the action was undone, so the map shouldn't
        # keep pretending it happened.
        if action in self.executed_actions:
            self.executed_actions.remove(action)
