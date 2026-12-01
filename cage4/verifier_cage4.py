"""The uncertainty-aware verifier, ported to CybORG CAGE Challenge 4.

CAGE 4 is bigger than CAGE 2: four networks, nine security zones, five
defender agents (one per zone group), green users whose work the defenders
must not break, and mission phases. Two defender actions can do damage:

  Restore h                  wipes and rebuilds host h: it removes the
                             attacker, but the host is offline meanwhile
  BlockTrafficZone dst<-src  stops traffic from one zone to another: it can
                             cut the attacker off, but green users who need
                             that route fail their work (a reward penalty)

The verifier gates exactly those two. It is a central service that reads
every defender's observations, the way a security layer would sit above
several agents.

What it can see per host (from the defenders' own observations):
  alerts     suspicious processes or connections reported by monitoring
  confirmed  malware found by an Analyse action (file density 0.9)
plus when each host was last analysed and last restored. That is the
whole map. Nothing here reads the true state; only the oracle does.

The three pictures, for "is the attacker on this host?":
  known      malware confirmed since the last restore
  possible   known, or an alert in the last ALERT_WINDOW steps
  worst      possible, or the host hasn't been analysed for STALE steps
             while a neighbour in the same zone shows activity
For a zone (for blocks), the picture is "any host in it compromised".
"""

from dataclasses import dataclass, field

ALERT_WINDOW = 10     # an alert keeps counting as evidence for this long
STALE = 25            # a host unanalysed this long can't be ruled out
RESCAN_GAP = 5        # don't re-analyse the same host more often than this


def subnet_of(host):
    return host.rsplit("_subnet", 1)[0] + "_subnet" if "_subnet" in host else host


@dataclass
class HostBelief:
    last_alert: int = -999
    last_confirmed: int = -999
    last_analysed: int = -999
    last_restored: int = -999
    last_clean_scan: int = -999   # an Analyse that came back with no malware


@dataclass
class Verdict:
    approve: bool
    reason: str
    substitute: str = None      # an action label to run instead (a re-scan)
    disagreed: bool = False


class BeliefMap4:
    def __init__(self):
        self.hosts = {}
        self.step = 0

    def h(self, host):
        return self.hosts.setdefault(host, HostBelief())

    def update(self, raw_obs_by_agent, step):
        """Fold every defender's raw observation into the map."""
        self.step = step
        for raw in raw_obs_by_agent.values():
            for host, v in raw.items():
                if host in ("success", "action", "message") or not isinstance(v, dict):
                    continue
                b = self.h(host)
                if any(p.get("Connections") for p in v.get("Processes", [])):
                    b.last_alert = step
                found = any(f.get("Density") == 0.9 for f in v.get("Files", []))
                if found:
                    b.last_confirmed = step
                elif b.last_analysed == step - 1:
                    # An Analyse's result shows up one step after the action.
                    b.last_clean_scan = step

    def note_action(self, kind, host, step):
        b = self.h(host)
        if kind == "Analyse":
            b.last_analysed = step
        elif kind == "Restore":
            b.last_restored = step

    # --- pictures --------------------------------------------------------
    def compromised(self, host, picture):
        b, now = self.h(host), self.step
        confirmed = b.last_confirmed > b.last_restored
        if picture == "known":
            return confirmed
        alerted = b.last_alert > b.last_restored and now - b.last_alert <= ALERT_WINDOW
        if picture == "possible":
            return confirmed or alerted
        if confirmed or alerted:
            return True
        stale = now - max(b.last_analysed, b.last_restored) > STALE
        zone_active = any(
            other != host and subnet_of(other) == subnet_of(host) and
            (o.last_confirmed > o.last_restored or now - o.last_alert <= ALERT_WINDOW)
            for other, o in self.hosts.items())
        return stale and zone_active

    def evidence(self, host):
        """What we know about one host, as a short key for the calibration
        table: confirmed malware, how old the latest alert is, whether a
        re-scan has come back clean since that alert, whether a neighbour
        in the zone is active, and whether the host is stale."""
        b, now = self.h(host), self.step
        confirmed = b.last_confirmed > b.last_restored
        if b.last_alert > b.last_restored:
            age = now - b.last_alert
            alert = "0-3" if age <= 3 else "4-10" if age <= 10 else "11-25" if age <= 25 else "26+"
        else:
            alert = "none"
        clean = b.last_clean_scan >= b.last_alert and b.last_clean_scan > b.last_restored
        zone = any(other != host and subnet_of(other) == subnet_of(host) and
                   (o.last_confirmed > o.last_restored or now - o.last_alert <= ALERT_WINDOW)
                   for other, o in self.hosts.items())
        stale = now - max(b.last_analysed, b.last_restored) > STALE
        return f"c{int(confirmed)}|a:{alert}|clean{int(clean)}|zone{int(zone)}|stale{int(stale)}"

    def zone_compromised(self, subnet, picture):
        return any(subnet_of(h) == subnet and self.compromised(h, picture) for h in self.hosts)


def parse(label):
    """('Restore', host) / ('Block', dst_subnet, src_subnet) / (kind, None)."""
    parts = label.split(" ")
    kind = parts[0]
    if kind == "Restore" or kind == "Analyse":
        return kind, parts[1]
    if kind == "BlockTrafficZone":
        dst, src = label.split(" ", 1)[1].split(" <- ")
        return "Block", dst.split(" ")[0], src.split(" ")[0]
    return kind, None


def coarse(key):
    """Back-off key when a fine cell has too few samples."""
    return "|".join(key.split("|")[:3])


MIN_CELL = 20


class CageVerifier4:
    """modes: naive (trusts confirmed malware only), aware (ours),
    calibrated (ours, with the Restore decision read off a calibration
    table: see calibrate.py)."""

    def __init__(self, mode="aware", table=None, threshold=0.5):
        self.mode = mode
        self.beliefs = BeliefMap4()
        self.table = table or {}
        self.threshold = threshold

    def p_attacker(self, host):
        """P(attacker on host | what we know), from the table, backing off to
        a coarser key and then to the overall rate when a cell is thin."""
        key = self.beliefs.evidence(host)
        for k in (key, coarse(key), "all"):
            cell = self.table.get(k)
            if cell and cell[1] >= MIN_CELL:
                return cell[0] / cell[1]
        return 0.5

    def verify(self, label, analyse_label_for):
        p = parse(label)
        if p[0] == "Restore":
            host = p[1]
            pics = {pic: self.beliefs.compromised(host, pic) for pic in ("known", "possible", "worst")}
            what = f"attacker on {host}"
        elif p[0] == "Block":
            src = p[2]
            pics = {pic: self.beliefs.zone_compromised(src, pic) for pic in ("known", "possible", "worst")}
            what = f"attacker in {src}"
        else:
            return Verdict(True, "not gated")

        if self.mode == "naive":
            return Verdict(pics["known"], f"naive: {what} = {pics['known']}")

        # The operational half of the check. A zone block stays in place
        # until someone lifts it, and every green user whose work crosses
        # that route fails meanwhile. That breaks legitimate services, and
        # the verifier's rule for an action that breaks services is the same
        # everywhere: it doesn't approve it alone, it escalates. With no
        # analyst in this harness, an escalated block doesn't run. (Our
        # first CAGE 4 port only asked whether the attacker was there, and
        # let through about 25 blocks per game that cost about 40 points
        # each.)
        if p[0] == "Block":
            return Verdict(False, f"blocking {p[2]} -> {p[1]} cuts legitimate traffic: escalate",
                           disagreed=len(set(pics.values())) > 1)

        if self.mode == "calibrated" and p[0] == "Restore":
            return self._calibrated_restore(host, pics, analyse_label_for)

        if len(set(pics.values())) == 1:
            return Verdict(pics["known"], f"pictures agree: {what} = {pics['known']}")

        # The pictures disagree. For a Restore the doubt is about one host,
        # and Analyse settles it, so re-scan first unless we just did.
        if p[0] == "Restore":
            b = self.beliefs.h(host)
            if self.beliefs.step - b.last_analysed >= RESCAN_GAP and analyse_label_for(host):
                return Verdict(False, f"unsure about {host}: analyse first",
                               substitute=analyse_label_for(host), disagreed=True)
            # We re-scanned it moments ago. The re-scan is what settles the
            # doubt, so its answer ("known") decides, not the alert it was
            # sent to check. (Found by the jumpy-agent test: falling back to
            # the worried guess here approved ~18 needless restores a game.)
            if b.last_analysed > b.last_restored:
                return Verdict(pics["known"], f"re-scanned {host}: attacker = {pics['known']}",
                               disagreed=True)
        # A zone can't be re-scanned in one step. Act on the best guess.
        return Verdict(pics["possible"], f"best guess: {what} = {pics['possible']}", disagreed=True)

    def _calibrated_restore(self, host, pics, analyse_label_for):
        """Same structure as `aware` (confirmed -> act; doubt -> re-scan),
        but a clean re-scan is weak evidence, not proof: how much it lowers
        the chance of an attacker is measured, not assumed. The threshold
        comes from the cost of each mistake, chosen on design games."""
        if pics["known"]:
            return Verdict(True, f"confirmed malware on {host}")
        p = self.p_attacker(host)
        if p >= self.threshold:
            return Verdict(True, f"P(attacker on {host}) = {p:.2f} >= {self.threshold}",
                           disagreed=len(set(pics.values())) > 1)
        b = self.beliefs.h(host)
        clean_since_alert = b.last_clean_scan >= b.last_alert and b.last_clean_scan > b.last_restored
        if (not clean_since_alert and self.beliefs.step - b.last_analysed >= RESCAN_GAP
                and analyse_label_for(host)):
            return Verdict(False, f"P(attacker on {host}) = {p:.2f}: analyse first",
                           substitute=analyse_label_for(host), disagreed=True)
        return Verdict(False, f"P(attacker on {host}) = {p:.2f} < {self.threshold}",
                       disagreed=len(set(pics.values())) > 1)
