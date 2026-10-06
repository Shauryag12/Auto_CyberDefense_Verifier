"""Build the verifier's map by simulating what real monitoring would record.

If a person hand-writes which relationships the verifier can't see, the
experiment ends up testing that person's choices. So instead this script
applies a fixed set of rules, one per monitoring tool, to the ground truth,
and whatever falls through the gaps between tools becomes the verifier's
blind spots. That's how blind spots arise in real organisations too: nobody
chooses them, they're simply where no tool happens to look.

The rules (each one is a known limitation of that kind of tool):

  flow_logs      see a dependency only if one endpoint is monitored AND the
                 log history is longer than the dependency's cycle, so a
                 monthly job is invisible in 14 days of logs. Flows can't
                 tell a load-balanced pool from a hard dependency, so they
                 only report the members they actually saw.
  service_map    (APM) sees continuous service-to-service calls between
                 instrumented services, including whole redundant pools.
  cmdb           lists whatever someone documented, as old as when they
                 documented it, including relationships retired long ago.
                 Where fresh flow logs contradict it, that's recorded as
                 evidence against.
  vuln_scanner   sees exploitable network paths to hosts inside its scope.
  identity_graph sees credential relationships between AD-joined hosts only.
  edr            sees secrets stored on hosts where the agent is installed.
  security_review knows about pipeline paths someone assessed, as of then.
  (undocumented access is seen by nothing; only a re-scan of the host finds it)

Usage:  python tools/build_view.py data/scenarios/enterprise
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from models.environment import parse_requirement  # noqa: E402

CYCLE_DAYS = {"continuous": 1, "daily": 1, "weekly": 7, "monthly": 30}
# Roughly how long ago a flow of this rhythm was last seen, on average.
LAST_SEEN = {"continuous": 0, "daily": 1, "weekly": 3, "monthly": 12}
VISIBLE = 0.5   # below this coverage a host's own traffic isn't reliably logged


def build(scenario_dir):
    scenario_dir = Path(scenario_dir)
    truth = json.loads((scenario_dir / "environment.json").read_text())
    obs = json.loads((scenario_dir / "observability.json").read_text())

    view = build_from_dicts(truth, obs)
    out = scenario_dir / "verifier_view.json"
    out.write_text(json.dumps(view, indent=1) + "\n")
    return truth, view


def build_from_dicts(truth, obs):
    """The core of build(), working on in-memory dicts instead of files.

    Pulled out so the experiment can generate hundreds of networks without
    touching disk, while the single-scenario build() and everything it feeds
    stay exactly as they were.
    """
    mon = obs["hosts"]
    ad = {h["id"]: h.get("ad_joined", False) for h in truth["hosts"]}

    def seen_by_flows(a, b, cycle):
        # Either end can log the connection, as long as it's visible and
        # its history is long enough to have caught at least one occurrence.
        return any(
            mon[h]["coverage"] >= VISIBLE and mon[h]["history_days"] >= cycle
            for h in (a, b)
        )

    def flows_could_have_seen(a, b):
        # Used for negative evidence: two weeks of visible logs is enough to
        # say "nothing continuous or daily happens here".
        return any(mon[h]["coverage"] >= VISIBLE and mon[h]["history_days"] >= 14 for h in (a, b))

    dependencies = []

    def add(service, alternatives, evidence, note=""):
        if not evidence:
            return
        entry = {"service": service}
        if len(alternatives) > 1:
            entry["needs_one_of"] = sorted(alternatives)
        else:
            entry["needs"] = list(alternatives)
        entry["evidence"] = evidence
        if note:
            entry["note"] = note
        dependencies.append(entry)

    for raw in truth["dependencies"]:
        req = parse_requirement(raw)
        freq = raw.get("frequency", "continuous") if isinstance(raw, dict) else "continuous"
        documented = raw.get("documented", True) if isinstance(raw, dict) else True
        cycle = CYCLE_DAYS[freq]

        # APM knows the whole pool, so it reports the redundancy correctly.
        apm_sees = (freq == "continuous" and mon[req.service].get("apm")
                    and all(mon[a].get("apm") for a in req.alternatives))

        seen_alts = [a for a in req.alternatives if seen_by_flows(req.service, a, cycle)]
        evidence_full = []
        if apm_sees:
            evidence_full.append({"source": "service_map", "last_seen_days": 0})
        if documented:
            evidence_full.append({"source": "cmdb", "last_seen_days": raw.get("documented_days_ago", 60)
                                  if isinstance(raw, dict) else 60})

        flow_obs = {"source": "flow_logs", "last_seen_days": LAST_SEEN[freq]}
        if seen_alts and set(seen_alts) == set(req.alternatives):
            add(req.service, req.alternatives, evidence_full + [flow_obs])
        else:
            # Flows saw only part of a pool (or nothing): they back a narrower
            # claim, and the full claim rests on the other sources alone.
            if seen_alts:
                add(req.service, seen_alts, [flow_obs])
            if evidence_full and documented and not apm_sees and not seen_alts \
                    and all(flows_could_have_seen(req.service, a) for a in req.alternatives):
                # Documented, but two weeks of good logs show nothing. That's a
                # genuine conflict (usually a job that runs less often than the
                # log window), and it should look like one.
                evidence_full.append({"source": "flow_logs", "last_seen_days": 1, "observed": False})
            add(req.service, req.alternatives, evidence_full)

    for raw in truth.get("retired_dependencies", []):
        req = parse_requirement(raw)
        evidence = [{"source": "cmdb", "last_seen_days": raw.get("documented_days_ago", 365)}]
        if all(flows_could_have_seen(req.service, a) for a in req.alternatives):
            evidence.append({"source": "flow_logs", "last_seen_days": 1, "observed": False})
        add(req.service, req.alternatives, evidence)

    attack_paths = []
    for edge in truth["attack_paths"]:
        src, dst, kind = edge["from"], edge["to"], edge["kind"]
        evidence = []
        if kind == "exploit" and mon[dst]["coverage"] >= VISIBLE:
            evidence.append({"source": "vuln_scanner", "last_seen_days": 7})
        elif kind == "credential" and ad[src] and ad[dst]:
            evidence.append({"source": "identity_graph", "last_seen_days": 1})
        elif kind == "local_secret" and mon[src].get("edr"):
            evidence.append({"source": "edr", "last_seen_days": 2})
        elif kind == "pipeline":
            evidence.append({"source": "security_review",
                             "last_seen_days": edge.get("documented_days_ago", 90)})
        if evidence:
            attack_paths.append({"from": src, "to": dst, "kind": kind, "evidence": evidence})

    view = {
        "_about": "GENERATED by tools/build_view.py from environment.json + observability.json. "
                  "Do not edit by hand; change the monitoring profile and rebuild.",
        "half_life_days": obs.get("half_life_days", 30),
        "rare_cycle_days": obs.get("rare_cycle_days", 30),
        "sources": obs["sources"],
        "hosts": {h: {"coverage": m["coverage"], "last_scanned_days": m["last_scanned_days"],
                      "history_days": m["history_days"]} for h, m in mon.items()},
        "dependencies": dependencies,
        "attack_paths": attack_paths,
    }
    return view


def report(truth, view):
    """Say plainly what the monitoring missed, so the blind spots are visible
    to us, the experimenters, even though the verifier can't see them."""
    true_deps = {(r.service, r.alternatives) for r in map(parse_requirement, truth["dependencies"])}
    seen_deps = {(r.service, r.alternatives) for r in map(parse_requirement, view["dependencies"])}
    true_att = {(e["from"], e["to"]) for e in truth["attack_paths"]}
    seen_att = {(e["from"], e["to"]) for e in view["attack_paths"]}

    print(f"Dependencies: {len(true_deps)} real, {len(true_deps & seen_deps)} observed exactly")
    for s, a in sorted(true_deps - seen_deps):
        print(f"  missed or only partly seen: {s} needs {' | '.join(a)}")
    for s, a in sorted(seen_deps - true_deps):
        print(f"  believed but not real (as stated): {s} needs {' | '.join(a)}")
    print(f"Attack edges: {len(true_att)} real, {len(true_att & seen_att)} observed")
    for s, d in sorted(true_att - seen_att):
        print(f"  unseen: {s} -> {d}")


if __name__ == "__main__":
    t, v = build(sys.argv[1] if len(sys.argv) > 1 else "data/scenarios/enterprise")
    report(t, v)
