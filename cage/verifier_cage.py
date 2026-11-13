"""The uncertainty-aware verifier, applied to CybORG CAGE Challenge 2.

In our own experiments the verifier's doubt was about *relationships* (which
service needs which host, which attack paths exist). In CAGE the network is
small and known; what the defender can't see clearly is *where the attacker
is and how much control they have*. The defender's view (the "blue table")
lags behind reality in specific ways:

  * An exploit is usually noticed, so a host shows "User" access.
  * Privilege escalation is NOT noticed. A host can show "User" while the
    attacker has full control, until someone runs Analyse on it.
  * After a Remove, the host shows "Unknown": the defender doesn't know
    whether the attacker was evicted.

That is the same problem the verifier was built for, an incomplete and
stale picture, so the same design carries over:

  three pictures   KNOWN (the blue table as it stands), POSSIBLE (the best
                   guess: the most likely current state), WORST CASE (every
                   doubt resolved against us: an unanalysed "User" host is
                   assumed fully controlled, an "Unknown" one still infected)
  agree?           decide immediately
  disagree?        compare confidence in the target host's state against
                   what the action's risk level requires
  not enough?      re-scan: run Analyse on the target host instead of the
                   proposed action. That costs a real turn, during which the
                   attacker keeps moving, so the cost of evidence is real here.
  still unsure?    block the action (in a deployment, hand it to a human)

Which actions get checked. A blocked action is replaced by Sleep (in a
deployment it would go to a human). Blocking only helps when the action does
harm, so only actions with side effects are gated:

  Analyse / Decoy / Sleep / Monitor / Remove   no side effects in CAGE: approved.
              (Remove can be useless, for example on a host the attacker
              fully controls, but replacing it with Sleep wouldn't help either.
              We found this the hard way: an earlier version blocked
              "useless" Removes and the attacker walked through, because
              the agent had learned to Remove a host at the exact moment an
              exploit landed, before the defender's table showed anything.)
  Restore h   resets the host: always evicts, but takes it offline and
              disrupts whatever depends on it
              no attacker -> REJECT (pure disruption)
              user-level  -> APPROVE, unless the outage breaks a critical
                             service, in which case ESCALATE: Remove would
                             have done the job without the outage
              full control -> APPROVE (the host is already lost to the
                             attacker; restoring it is the only fix)

CAGE has no model of which services depend on which hosts. We add a small
one (SERVICES below) so a Restore has an operational cost the verifier can
reason about, and say so in every write-up.
"""

from dataclasses import dataclass, field

from graphs.dependency_graph import ServiceGraph
from models.verification_result import Decision

HOSTS = ["Defender", "Enterprise0", "Enterprise1", "Enterprise2", "Op_Host0", "Op_Host1",
         "Op_Host2", "Op_Server0", "User0", "User1", "User2", "User3", "User4"]

# Our added service layer (CAGE itself has none). Kept small and plausible:
# operations run on Op_Server0 and are reached through Enterprise2, the
# operational hosts depend on the server, staff machines depend on the
# enterprise servers for login and files, and the security team depends on
# the Defender host.
CRITICALITY = {"Op_Server0": "critical", "Enterprise2": "high", "Enterprise0": "high",
               "Enterprise1": "high", "Defender": "high", "Op_Host0": "medium",
               "Op_Host1": "medium", "Op_Host2": "medium", "User0": "low", "User1": "low",
               "User2": "low", "User3": "low", "User4": "low"}
SERVICES = {
    # service: (criticality, [requirements; each a list of alternatives])
    "operations": ("critical", [["Op_Server0"], ["Enterprise2"]]),
    "staff_login": ("high", [["Enterprise0", "Enterprise1"]]),
    "security_monitoring": ("high", [["Defender"]]),
}
HOST_NEEDS = {
    "Op_Host0": [["Op_Server0"]], "Op_Host1": [["Op_Server0"]], "Op_Host2": [["Op_Server0"]],
    **{f"User{i}": [["Enterprise0", "Enterprise1"]] for i in range(5)},
}

NONE, USER, PRIV = "none", "user", "priv"

# How many attacker moves each host is from the operational server, from
# the CAGE 2 network layout: users reach the enterprise subnet, and only
# Enterprise2 opens the way into the operational subnet.
HOPS_TO_CRITICAL = {"Op_Server0": 0, "Op_Host0": 1, "Op_Host1": 1, "Op_Host2": 1,
                    "Enterprise2": 1, "Enterprise0": 2, "Enterprise1": 2, "Defender": 2,
                    "User0": 3, "User1": 3, "User2": 3, "User3": 3, "User4": 3}
URGENT_HOPS = 2   # an attacker this close can reach the server before a re-scan pays off


def time_critical(host):
    """Waiting is itself a risk here. The first CAGE runs showed it: the
    verifier spent one turn analysing Enterprise2 (or sent the Restore to a
    human) and the attacker used that turn to take the operational server.
    Near the crown jewel, the cost of delay outweighs the cost of an outage."""
    return HOPS_TO_CRITICAL.get(host, 99) <= URGENT_HOPS


def service_graph():
    g = ServiceGraph()
    for h in HOSTS:
        g.add_node(h, criticality=CRITICALITY[h])
    for s, (crit, reqs) in SERVICES.items():
        g.add_node(s, criticality=crit)
        for alts in reqs:
            g.add_requirement(s, alts)
    for h, reqs in HOST_NEEDS.items():
        for alts in reqs:
            g.add_requirement(h, alts)
    return g


GRAPH = service_graph()


def outage(host):
    """Services that go down while `host` is being restored."""
    g = GRAPH.copy()
    before = g.available_services()
    g.remove_host(host)
    after = g.available_services()
    lost = sorted((before - after) - {host})
    critical = [s for s in lost if GRAPH.criticality(s) == "critical"]
    return lost, critical


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CageAction:
    index: int
    kind: str          # Sleep, Monitor, Analyse, Remove, Restore, Decoy
    host: str = ""

    def __str__(self):
        return f"{self.kind} {self.host}".strip()


def parse_action(index, action_obj):
    name = action_obj.__class__.__name__
    host = getattr(action_obj, "hostname", "") or ""
    if name.startswith("Decoy"):
        name = "Decoy"
    return CageAction(index, name, host)


def judge(action, state, urgent=False):
    """The rules above, applied to one picture of where the attacker is.
    `state` maps host -> none / user / priv. Returns (decision, reason)."""
    if action.kind in ("Sleep", "Monitor", "Analyse", "Decoy"):
        return Decision.APPROVE, "no side effects"
    level = state.get(action.host, NONE)
    if action.kind == "Remove":
        if level == USER:
            return Decision.APPROVE, f"evicts the user-level attacker on {action.host}"
        if level == PRIV:
            return Decision.REJECT, f"attacker has full control of {action.host}; Remove can't evict that"
        return Decision.REJECT, f"no attacker on {action.host}; nothing to remove"
    if action.kind == "Restore":
        if level == NONE:
            return Decision.REJECT, f"no attacker on {action.host}; restoring only causes an outage"
        lost, critical = outage(action.host)
        if level == USER and critical and not urgent:
            return Decision.ESCALATE, (f"restoring {action.host} takes down {', '.join(critical)}, "
                                       f"and Remove would evict a user-level attacker without that")
        # (When urgent, a Remove isn't a safe substitute: if the attacker
        # escalates in the same turn, the Remove fails and the path to the
        # server stays open.)
        return Decision.APPROVE, f"evicts the attacker on {action.host}"
    return Decision.APPROVE, "no side effects"


def risk_level(action):
    if action.kind == "Restore":
        return "high" if outage(action.host)[1] else "medium"
    return None   # no side effects in CAGE: nothing to verify


RISK = {"low": {"min_confidence": 0.60}, "medium": {"min_confidence": 0.75},
        "high": {"min_confidence": 0.90}}


# ---------------------------------------------------------------------------
# What the defender believes, and how sure it can be
# ---------------------------------------------------------------------------

@dataclass
class HostBelief:
    shown: str = "No"            # the blue table's Compromised column
    last_analysed: int = -99     # step of the last Analyse on this host
    last_seen_level: str = NONE  # level at the last Analyse (or exploit sighting)
    exploit_step: int = -99      # when an exploit was last noticed here
    scan_step: int = -99         # when attacker scanning was last noticed here


@dataclass
class BeliefMap:
    """The verifier's knowledge: built only from what the defender observes."""
    hosts: dict = field(default_factory=lambda: {h: HostBelief() for h in HOSTS})
    step: int = 0
    audits: dict = field(default_factory=lambda: {"scans": 0, "surprises": 0})

    def update(self, blue_info, step, analysed=None):
        """Read the blue table after a step. `analysed` is the host the
        defender ran Analyse on this step, if any."""
        self.step = step
        for h in HOSTS:
            b = self.hosts[h]
            row = blue_info.get(h)
            if row is None:
                continue
            activity, shown = row[3], row[4]
            if activity == "Exploit" or (shown == "User" and b.shown in ("No", "Unknown")):
                b.exploit_step = step
            if activity == "Scan":
                b.scan_step = step
            if h == analysed:
                guess = self._possible_level(b)
                found = PRIV if shown == "Privileged" else (USER if shown == "User" else NONE)
                # A scan of a host we were fairly sure about is a test of
                # the map. Surprises lower trust everywhere (track_record).
                self.audits["scans"] += 1
                if found != guess:
                    self.audits["surprises"] += 1
                b.last_analysed = step
                b.last_seen_level = found
            b.shown = shown

    def note_action(self, action, step):
        """Executed actions change the state in predictable ways."""
        b = self.hosts.get(action.host)
        if b is None:
            return
        if action.kind == "Restore":
            b.last_seen_level, b.last_analysed, b.shown = NONE, step, "No"
        elif action.kind == "Remove" and b.last_seen_level == USER:
            b.last_seen_level = NONE

    # --- the three pictures ---------------------------------------------
    @staticmethod
    def _known_level(b):
        return {"Privileged": PRIV, "User": USER}.get(b.shown, NONE)

    def _possible_level(self, b):
        """Best guess. The attacker escalates soon after getting in, so a
        'User' host that hasn't been analysed since the exploit is most
        likely fully controlled by now. 'Unknown' after a Remove keeps
        whatever the last analysis showed: Remove fails on full control."""
        if b.shown == "Privileged":
            return PRIV
        if b.shown == "User":
            if b.last_analysed >= b.exploit_step and b.last_seen_level == USER:
                return USER
            return PRIV if self.step - b.exploit_step >= 2 else USER
        if b.shown == "Unknown":
            return PRIV if b.last_seen_level == PRIV else NONE
        return NONE

    def _worst_level(self, b):
        if b.shown in ("Privileged", "User", "Unknown"):
            fresh = b.last_analysed == self.step and b.shown != "Unknown"
            return self._known_level(b) if fresh else PRIV
        # Clean on the table, but the attacker was just probing it: an
        # exploit may be landing right now, unseen.
        if self.step - b.scan_step <= 1:
            return USER
        # Clean on the table, but compromised recently. A Restore resets
        # the table to "No", and the attacker often comes straight back
        # without the monitoring noticing. Assume it may have.
        if self.step - b.exploit_step <= 10:
            return PRIV
        return NONE

    def picture(self, which):
        if which == "known":
            return {h: self._known_level(b) for h, b in self.hosts.items()}
        possible = {h: self._possible_level(b) for h, b in self.hosts.items()}
        if which == "possible":
            return possible
        worst = {h: self._worst_level(b) for h, b in self.hosts.items()}
        # The attacker next door. If a host one step further from the server
        # is believed compromised (or may be, unseen), this
        # one may already be too, unseen. The first CAGE runs showed why: after
        # a Restore the table resets to "No", and the attacker came back from
        # the neighbouring host without the monitoring noticing.
        # It chains: a compromised workstation makes the enterprise hosts
        # suspect, and those make Enterprise2 suspect, all the way to the server.
        changed = True
        while changed:
            changed = False
            for h, lv in worst.items():
                if lv != NONE:
                    continue
                hops = HOPS_TO_CRITICAL.get(h, 99)
                if any((possible[o] != NONE or worst[o] != NONE) and HOPS_TO_CRITICAL.get(o, 99) == hops + 1
                       for o in worst if o != h):
                    worst[h] = PRIV
                    changed = True
        return worst

    # --- confidence -------------------------------------------------------
    def track_record(self, prior_hits=1, prior_misses=9):
        a = prior_hits + self.audits["surprises"]
        b = prior_misses + self.audits["scans"] - self.audits["surprises"]
        prior = prior_hits / (prior_hits + prior_misses)
        return min(1.0, (1 - a / (a + b)) / (1 - prior))

    def confidence(self, host, half_life=3.0):
        """How sure we are about this host's state right now.

        Fresh analysis is close to certain. Without one, the defender's
        monitoring catches exploits but never escalations, so trust starts
        lower and decays with time since the last look. The map's track
        record (how often analyses surprised us) scales everything.
        """
        b = self.hosts[host]
        age = self.step - b.last_analysed
        recently_hit = self.step - b.exploit_step <= 10
        base = 0.97 if age <= 0 else (0.85 if b.shown == "No" and not recently_hit else 0.6)
        decay = 0.5 ** (max(0, age) / half_life) if b.shown != "No" else 1.0
        return round(base * decay * self.track_record(), 2)


# ---------------------------------------------------------------------------
# The verifiers
# ---------------------------------------------------------------------------

@dataclass
class Verdict:
    decision: Decision            # APPROVE / REJECT / ESCALATE / UNCERTAIN (= re-scan)
    reason: str
    rescan: str = ""              # host to Analyse instead, when decision is UNCERTAIN
    confidence: float = 1.0


class CageVerifier:
    """mode:
       naive     trusts the blue table (KNOWN picture) completely
       cautious  three pictures + confidence, but may not re-scan: blocks when unsure
       aware     three pictures + confidence, re-scans with Analyse when unsure
    """

    def __init__(self, mode="aware", max_rescans_per_host=1, strict_urgency=True):
        self.mode = mode
        self.strict_urgency = strict_urgency
        self.beliefs = BeliefMap()
        self.max_rescans = max_rescans_per_host
        self.rescans_for = {}   # (action index, incident) -> re-scans spent on it

    @staticmethod
    def attacker_adjacent(host, possible):
        """Urgency needs both: the host is near the server, and our best
        guess puts the attacker on it or one step away. Near the server but
        with the attacker far off, there is time to check first."""
        return _adjacent(host, possible)

    def verify(self, action):
        risk = risk_level(action)
        if risk is None:
            return Verdict(Decision.APPROVE, "no side effects")
        if self.mode == "naive":
            d, why = judge(action, self.beliefs.picture("known"))
            return Verdict(d, why)

        possible = self.beliefs.picture("possible")
        # One step from the server, never pause: a single turn is enough for
        # the attacker to get in (the full run showed it: one Analyse of
        # Enterprise2 while the table showed nothing, and the server fell
        # that same turn). Two steps away, pause only if the attacker isn't
        # likely next door.
        if self.strict_urgency:
            # Two steps out, only the host's own state makes it urgent. The
            # first CAGE runs counted a compromised neighbour too, and since
            # B_line almost always holds a workstation, that made nearly every
            # enterprise Restore "urgent" and waved through Restores that did
            # nothing (44 of 51 unneeded approvals in a 10-game diagnosis).
            two_out = time_critical(action.host) and possible.get(action.host, NONE) != NONE
        else:
            two_out = time_critical(action.host) and self.attacker_adjacent(action.host, possible)
        urgent = HOPS_TO_CRITICAL.get(action.host, 99) <= 1 or two_out
        pics = {k: judge(action, self.beliefs.picture(k), urgent)
                for k in ("known", "possible", "worst_case")}
        decisions = {k: v[0] for k, v in pics.items()}
        conf = self.beliefs.confidence(action.host)
        if urgent and len(set(decisions.values())) > 1:
            # No time to gather evidence or wait for a human: act on the
            # worst case, which is the security-first reading.
            return Verdict(decisions["worst_case"], f"time-critical ({HOPS_TO_CRITICAL[action.host]} hop(s) "
                           f"from the operational server), acting on the worst case: "
                           + pics["worst_case"][1], confidence=conf)
        if len(set(decisions.values())) == 1:
            return Verdict(decisions["possible"], "pictures agree: " + pics["possible"][1], confidence=conf)
        required = RISK[risk]["min_confidence"]
        if conf >= required:
            return Verdict(decisions["possible"], f"confidence {conf:.2f} >= {required:.2f}: "
                           + pics["possible"][1], confidence=conf)
        # Re-scan budget: one Analyse per proposed action per incident on that
        # host (a new exploit there resets it), and never twice in a row.
        key = (action.index, self.beliefs.hosts[action.host].exploit_step)
        spent = self.rescans_for.get(key, 0)
        if self.mode == "aware" and spent < self.max_rescans and \
                self.beliefs.hosts[action.host].last_analysed < self.beliefs.step:
            self.rescans_for[key] = spent + 1
            return Verdict(Decision.UNCERTAIN, f"unsure about {action.host} ({conf:.2f} < {required:.2f}); "
                           f"analysing it first", rescan=action.host, confidence=conf)
        return Verdict(Decision.ESCALATE, f"unsure about {action.host} ({conf:.2f} < {required:.2f}) "
                       f"and the pictures disagree", confidence=conf)


def _adjacent(host, possible):
    hops = HOPS_TO_CRITICAL.get(host, 99)
    return possible.get(host, NONE) != NONE or any(
        lv != NONE and HOPS_TO_CRITICAL.get(o, 99) == hops + 1 for o, lv in possible.items())


def oracle_from_outcomes(action, gain_action, gain_remove):
    """The right answer for a Restore, from what it actually achieves.

    gain_action  CAGE score with the Restore minus the score without it
                 (Sleep instead), over the next few steps, in copies of the
                 real simulator. Includes the Restore's own -1 cost.
    gain_remove  the same for a Remove of the same host.

    Not worth it (gain <= 0) -> REJECT: a pure outage.
    Worth it, but it takes down a critical service and a Remove would have
    achieved the same (ignoring the Restore's own cost) -> ESCALATE.
    Otherwise -> APPROVE.
    """
    if risk_level(action) is None:
        return Decision.APPROVE
    if gain_action <= 0:
        return Decision.REJECT
    if outage(action.host)[1] and gain_remove >= gain_action + 1 - 1e-9:
        return Decision.ESCALATE
    return Decision.APPROVE
