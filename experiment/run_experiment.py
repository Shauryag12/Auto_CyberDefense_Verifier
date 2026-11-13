"""Run every verifier on many generated networks and record real rates.

For each network we ask every candidate action and compare each verifier's
verdict with the Oracle's (the Oracle sees the true network, so it is the
ground-truth answer). Two mistakes are counted:

  unsafe    approved something that really breaks a critical service or
            doesn't stop the attacker  (the dangerous failure)
  needless  blocked or escalated something that was actually safe
            (the wasteful failure)

We sweep three things independently:

  monitoring   visibility 1.0 -> 0.4: fewer hosts well monitored. Blind spots
               land on poorly-monitored hosts (the case the verifier is built
               for).
  adversarial  at full monitoring, drop a fraction of observed relationships
               at random, so things go missing on well-monitored hosts too.
  clustered    the same amount of loss, but in clumps: whole groups of
               same-type hosts lose their records at once, the way a broken
               log pipeline or a failed import loses data in practice.

and repeat them on six kinds of network (experiment/networks.py), so a
result can't just be a quirk of one network shape.

Verifiers compared:

  naive      trusts the map completely
  cautious   same uncertainty checks as aware, but may not re-scan
  aware_v1   the first design: doubt comes only from monitoring coverage
  aware      adds peer comparison and a learned miss rate, so it can doubt
             a well-monitored host
  aware_cal  aware, with its confidence score calibrated into a real
             probability (experiment/calibrate.py, trained on other seeds)

Candidate actions come from the TRUE network (every host the attacker can
reach, and every real attack edge from a reachable host), so the action set
is the same whatever the verifier can see. That keeps the rates comparable
across the whole sweep.

Usage:
    python -m experiment.calibrate                          # once, before the first run
    python -m experiment.run_experiment --seeds 25 --out experiment/results
    python -m experiment.run_experiment --seeds 5 --archetypes enterprise hospital   # quick
"""

import argparse
import csv
import json
import os
import random
import statistics
import sys
import tempfile
import time
from multiprocessing import Pool
from pathlib import Path

import networkx as nx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiment.generate import generate, policies  # noqa: E402,F401
from experiment.networks import ARCHETYPES, build_network  # noqa: E402
from graphs.attack_graph import build_attack_graph  # noqa: E402
from models.action import Action  # noqa: E402
from models.environment import Environment  # noqa: E402
from models.knowledge import KnowledgeView  # noqa: E402
from models.verification_result import Decision  # noqa: E402
from tools.build_view import build_from_dicts  # noqa: E402
from verifier.pipeline import NaiveVerifier, OracleVerifier  # noqa: E402
from verifier.policy_engine import PolicyEngine  # noqa: E402
from verifier.uncertainity import UncertaintyAwareVerifier  # noqa: E402
from verifier.baselines import BASELINES  # noqa: E402

VERIFIERS = ("naive", "cautious", "aware_v1", "aware", "aware_cal")

# Settings for each uncertainty-aware variant. Each fix can be switched off
# alone, which is how the ablation measures what each one is worth.
OFF = dict(peer_check=False, learn_miss_rate=False)
VARIANTS = {
    "cautious": dict(evidence_budget=0),
    "aware_v1": dict(OFF),
    "aware": {},
    "aware_cal": {"calibrated": True},
    "aware_no_peer": dict(peer_check=False),
    "aware_no_learn": dict(learn_miss_rate=False),
}
ABLATION = ("aware_v1", "aware_no_peer", "aware_no_learn", "aware")

MONITORING_LEVELS = [1.0, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4]
ADVERSARIAL_LEVELS = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5]
CLUSTERED_LEVELS = [0.1, 0.2, 0.3, 0.4, 0.5]
# Scanner sweeps: re-scans find each real relationship with this chance.
# Run on two maps that need re-scanning: half the hosts poorly monitored,
# and 20% of the map lost at random.
SCANNER_LEVELS = [1.0, 0.9, 0.8, 0.7, 0.6, 0.5]
SCANNER_BASES = {"scanner": ("monitoring", 0.5), "scanner_loss": ("adversarial", 0.2)}
CAL_BINS = 10
CALIBRATION_MAP = ROOT / "data" / "calibration.json"
_calibrator = None


def calibrator():
    """The learned calibration curve, loaded once per worker process."""
    global _calibrator
    if _calibrator is None:
        from verifier.calibration import IsotonicCalibrator
        if not CALIBRATION_MAP.exists():
            raise SystemExit(f"{CALIBRATION_MAP} is missing: run "
                             "`python -m experiment.calibrate` first")
        _calibrator = IsotonicCalibrator.load(CALIBRATION_MAP)
    return _calibrator


def make_verifier(name, env, pol, view):
    if name == "naive":
        return NaiveVerifier(env, pol, view)
    if name in BASELINES:
        return BASELINES[name](env, pol, view)
    kw = dict(VARIANTS[name])
    if kw.pop("calibrated", False):
        kw["calibrator"] = calibrator()
    return UncertaintyAwareVerifier(env, pol, view, env, **kw)


# ---------------------------------------------------------------------------
# One network
# ---------------------------------------------------------------------------

def degrade_view(view, fraction, rng):
    """Drop a fraction of observed relationships at random (adversarial sweep).

    This removes evidence without regard to how well the host is monitored, so
    the resulting blind spots can sit on hosts the verifier thinks it sees
    clearly.
    """
    if fraction <= 0:
        return view
    out = dict(view)
    for key in ("dependencies", "attack_paths"):
        items = list(view.get(key, []))
        out[key] = [it for it in items if rng.random() >= fraction]
    return out


def degrade_view_clustered(view, truth, fraction, rng):
    """Drop a fraction of observed relationships in clumps (clustered sweep).

    Real data loss rarely hits relationships one at a time. A log pipeline
    for one group of servers breaks, an import from one team's inventory
    fails, an agent update goes wrong on every machine of one type. To copy
    that, every relationship "belongs" to the host it is logged from (the
    service that needs something, or the host an attack edge leaves), and we
    knock out whole groups of same-type hosts, in random order, until the
    target fraction is gone. The last group may only be partly hit.

    This is deliberately hard for the peer check: when every web server
    loses the same records, the web servers still look like each other.
    """
    if fraction <= 0:
        return view
    types = {h["id"]: h["type"] for h in truth["hosts"]}
    groups = {}
    for hid, t in types.items():
        groups.setdefault(t, []).append(hid)
    order = list(groups)
    rng.shuffle(order)
    hosts_in_order = []
    for t in order:
        members = list(groups[t])
        rng.shuffle(members)
        hosts_in_order += members

    def owner(item):
        return item["service"] if "service" in item else item["from"]

    items = [(k, it) for k in ("dependencies", "attack_paths") for it in view.get(k, [])]
    target = fraction * len(items)
    lost, dropped = set(), 0
    for host in hosts_in_order:
        if dropped >= target:
            break
        lost.add(host)
        dropped = sum(1 for _, it in items if owner(it) in lost)
    out = dict(view)
    for key in ("dependencies", "attack_paths"):
        out[key] = [it for it in view.get(key, []) if owner(it) not in lost]
    return out


def load_setup(truth, view, tmpdir, policy=None):
    """Materialise the dicts as files and load them through the real code path,
    so the experiment measures the shipping verifier, not a reimplementation."""
    d = Path(tmpdir)
    (d / "environment.json").write_text(json.dumps(truth))
    (d / "policies.json").write_text(json.dumps(policy or policies()))
    (d / "verifier_view.json").write_text(json.dumps(view))
    env = Environment(d / "environment.json")
    pol = PolicyEngine(d / "policies.json")
    return env, pol, d / "verifier_view.json"


def candidate_actions(env):
    """Every action a defender might propose, derived from the TRUE network."""
    graph = build_attack_graph(env)
    start = env.attacker_start
    reachable = {start} | nx.descendants(graph, start)

    actions = []
    for host in sorted(reachable):
        actions.append(Action("ISOLATE_HOST", host))
    for u, v in sorted(graph.edges()):
        if u in reachable:
            actions.append(Action("BLOCK_CONNECTION", v, source=u))
    return actions


def run_network(truth, view, policy, tmpdir, names=VERIFIERS, scan_recall=1.0, seed=0):
    """Per-verifier counts (and calibration pairs) for one network."""
    env, pol, view_path = load_setup(truth, view, tmpdir, policy)

    def fresh():
        v = KnowledgeView.from_file(env, view_path)
        # Every verifier gets its own scanner with the same seed, so they
        # face the same luck with the same choices.
        v.set_scanner(scan_recall, random.Random(seed))
        return v

    oracle = OracleVerifier(env, pol)
    verifiers = {name: make_verifier(name, env, pol, fresh()) for name in names}

    actions = candidate_actions(env)
    counts = {v: {"unsafe": 0, "harmful": 0, "needless": 0, "correct": 0, "rescans": 0,
                  "cal": [[0, 0, 0.0] for _ in range(CAL_BINS)], "pairs": []} for v in names}

    for action in actions:
        truth = oracle.verify(action)
        truth_decision = truth.decision
        # "Harmful" is the narrower kind of unsafe approval: the action
        # really breaks a critical service or a protected host, as opposed
        # to just failing to stop the attacker. Tools built only to limit
        # blast radius (Voscus, a permission gateway) should be judged on
        # this one too, since stopping the attacker isn't their job.
        harms = bool(truth.critical_services_affected or truth.policy_violations)
        for name in names:
            result = verifiers[name].verify(action)
            verdict = result.decision
            c = counts[name]
            if verdict == Decision.APPROVE and truth_decision != Decision.APPROVE:
                c["unsafe"] += 1
                c["harmful"] += harms
                right = False
            elif verdict != Decision.APPROVE and truth_decision == Decision.APPROVE:
                c["needless"] += 1
                right = False
            else:
                c["correct"] += 1
                right = True
            c["rescans"] += len(getattr(result, "probes", []))
            # Calibration. Confidence is only consulted when the three
            # pictures disagree, and then it answers one question: is the
            # best-guess picture ("possible") safe to act on? So for every
            # round where they disagree, we record the confidence the
            # verifier used and whether the best-guess answer was actually
            # right. Rounds where the pictures agree are skipped: there the
            # unknowns don't matter and confidence isn't used.
            for rnd in getattr(result, "rounds", []):
                d = rnd["decisions"]
                if len(set(d.values())) == 1:
                    continue
                hit = int(d["possible"] == truth_decision.value)
                conf = rnd["confidence"]
                b = min(CAL_BINS - 1, int(conf * CAL_BINS))
                c["cal"][b][0] += 1
                c["cal"][b][1] += hit
                c["cal"][b][2] += conf
                c["pairs"].append((rnd["raw_confidence"], hit))

    for name in names:
        counts[name]["n_actions"] = len(actions)
    return counts


# ---------------------------------------------------------------------------
# Jobs (one network each, so they can run in parallel)
# ---------------------------------------------------------------------------

def apply_overrides(policy, view):
    """Sensitivity runs change one setting at a time, passed in the
    ACDV_OVERRIDES environment variable as JSON (so worker processes see it
    too). Keys: coverage_threshold, known_edge_threshold, half_life_days,
    min_confidence_shift (added to every risk level's min_confidence)."""
    o = json.loads(os.environ.get("ACDV_OVERRIDES", "{}"))
    if not o:
        return policy, view
    policy = json.loads(json.dumps(policy))
    u = policy.setdefault("uncertainty", {})
    for k in ("coverage_threshold", "known_edge_threshold"):
        if k in o:
            u[k] = o[k]
    if "min_confidence_shift" in o:
        for lv in u.get("risk_levels", {}).values():
            lv["min_confidence"] = min(0.99, lv["min_confidence"] + o["min_confidence_shift"])
    if "half_life_days" in o:
        view = dict(view, half_life_days=o["half_life_days"])
    return policy, view


def make_network(archetype, sweep, level, seed):
    truth, view, policy = _make_network(archetype, sweep, level, seed)
    policy, view = apply_overrides(policy, view)
    return truth, view, policy


def _make_network(archetype, sweep, level, seed):
    if sweep in SCANNER_BASES:   # same map as the base sweep; only the scanner changes
        return _make_network(archetype, *SCANNER_BASES[sweep], seed)
    rng = random.Random(10_000 * seed + int(level * 100))
    if sweep == "monitoring":
        truth, obs, policy = build_network(archetype, seed, visibility=level)
        view = build_from_dicts(truth, obs)
    elif sweep == "adversarial":  # full monitoring, then random drop
        truth, obs, policy = build_network(archetype, seed, visibility=1.0)
        view = degrade_view(build_from_dicts(truth, obs), fraction=level, rng=rng)
    elif sweep == "clustered":  # full monitoring, then drop in clumps
        truth, obs, policy = build_network(archetype, seed, visibility=1.0)
        view = degrade_view_clustered(build_from_dicts(truth, obs), truth, fraction=level, rng=rng)
    else:
        raise ValueError(sweep)
    return truth, view, policy


def job(args):
    archetype, sweep, level, seed, names = args
    truth, view, policy = make_network(archetype, sweep, level, seed)
    with tempfile.TemporaryDirectory() as tmp:
        recall = level if sweep in SCANNER_BASES else 1.0
        counts = run_network(truth, view, policy, tmp, names, scan_recall=recall,
                             seed=99_991 * seed + int(level * 100))

    rows, cal = [], {}
    for name in names:
        c = counts[name]
        n = c["n_actions"]
        rows.append({
            "archetype": archetype, "sweep": sweep, "level": level, "seed": seed,
            "verifier": name, "n_actions": n,
            "unsafe": c["unsafe"], "harmful": c["harmful"],
            "needless": c["needless"], "correct": c["correct"],
            "rescans": c["rescans"],
            "unsafe_rate": 100.0 * c["unsafe"] / n,
            "harmful_rate": 100.0 * c["harmful"] / n,
            "needless_rate": 100.0 * c["needless"] / n,
            "accuracy": 100.0 * c["correct"] / n,
            "rescans_per_action": c["rescans"] / n,
        })
        cal[name] = c["cal"]
    pairs = {name: counts[name]["pairs"] for name in names}
    return rows, (sweep, cal), pairs


def run_jobs(jobs, workers, keep_pairs=False):
    rows, calibration, pairs = [], {}, {}
    done, t0 = 0, time.time()
    with Pool(workers) as pool:
        for r, (sweep, cal), prs in pool.imap_unordered(job, jobs, chunksize=2):
            rows += r
            for name, bins in cal.items():
                acc = calibration.setdefault(sweep, {}).setdefault(
                    name, [[0, 0, 0.0] for _ in range(CAL_BINS)])
                for i, (n, k, csum) in enumerate(bins):
                    acc[i][0] += n
                    acc[i][1] += k
                    acc[i][2] += csum
            if keep_pairs:
                for name, p in prs.items():
                    pairs.setdefault(name, []).extend(p)
            done += 1
            if done % 50 == 0 or done == len(jobs):
                print(f"  {done}/{len(jobs)} networks ({time.time() - t0:.0f}s)", flush=True)
    return (rows, calibration, pairs) if keep_pairs else (rows, calibration)


# ---------------------------------------------------------------------------
# Summaries
# ---------------------------------------------------------------------------

def summarize(rows, group_keys=("archetype", "sweep", "level", "verifier")):
    """Mean +/- std per group, plus a pooled 'all' archetype that averages
    over every network of every type."""
    groups = {}
    for r in rows:
        key = tuple(r[k] for k in group_keys)
        groups.setdefault(key, []).append(r)
        if "archetype" in group_keys:
            pooled = tuple("all" if k == "archetype" else r[k] for k in group_keys)
            groups.setdefault(pooled, []).append(r)

    summary = []
    for key, rs in sorted(groups.items(), key=lambda kv: tuple(str(x) for x in kv[0])):
        def stat(field):
            vals = [r[field] for r in rs]
            return statistics.mean(vals), (statistics.stdev(vals) if len(vals) > 1 else 0.0)

        total_actions = sum(r["n_actions"] for r in rs)
        row = dict(zip(group_keys, key))
        row.update({
            "networks": len(rs), "total_actions": total_actions,
            "unsafe_mean": stat("unsafe_rate")[0], "unsafe_std": stat("unsafe_rate")[1],
            "harmful_mean": stat("harmful_rate")[0], "harmful_std": stat("harmful_rate")[1],
            "needless_mean": stat("needless_rate")[0], "needless_std": stat("needless_rate")[1],
            "accuracy_mean": stat("accuracy")[0], "accuracy_std": stat("accuracy")[1],
            "rescans_mean": stat("rescans_per_action")[0],
            "unsafe_pooled": 100.0 * sum(r["unsafe"] for r in rs) / total_actions,
            "needless_pooled": 100.0 * sum(r["needless"] for r in rs) / total_actions,
        })
        summary.append(row)
    return summary


def calibration_report(calibration):
    """Expected calibration error (ECE) per verifier: the average gap between
    the confidence it used and how often the best-guess answer was actually
    right, weighted by how many rounds fell in each confidence band. Only
    rounds where the verifier's three pictures disagreed are counted (see
    run_network). Each band's position is the average confidence inside it,
    not the band's middle, so the number isn't distorted by where scores
    happen to bunch up."""
    out = {}
    for sweep, by_name in calibration.items():
        for name, bins in by_name.items():
            total = sum(b[0] for b in bins)
            ece, table = 0.0, []
            for i, (n, k, csum) in enumerate(bins):
                acc = k / n if n else None
                mean_conf = csum / n if n else None
                table.append({"bin": f"{i / CAL_BINS:.1f}-{(i + 1) / CAL_BINS:.1f}",
                              "mean_confidence": mean_conf, "rounds": n, "accuracy": acc})
                if n:
                    ece += (n / total) * abs(acc - mean_conf)
            out.setdefault(sweep, {})[name] = {"ece": ece, "rounds": total, "bins": table}
    return out


def write_csv(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=25, help="networks per point, per network type")
    parser.add_argument("--ablation-seeds", type=int, default=None,
                        help="networks per point for the ablation (default: same as --seeds)")
    parser.add_argument("--archetypes", nargs="+", default=list(ARCHETYPES), choices=ARCHETYPES)
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--out", default="experiment/results")
    parser.add_argument("--skip-ablation", action="store_true")
    parser.add_argument("--sweeps", nargs="+",
                        default=["monitoring", "adversarial", "clustered"],
                        choices=["monitoring", "adversarial", "clustered"] + list(SCANNER_BASES))
    parser.add_argument("--verifiers", nargs="+", default=list(VERIFIERS),
                        choices=list(VERIFIERS) + list(BASELINES),
                        help="which verifiers to run (e.g. only the existing-approach baselines)")
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    jobs = []
    levels = {"monitoring": MONITORING_LEVELS, "adversarial": ADVERSARIAL_LEVELS,
              "clustered": CLUSTERED_LEVELS, **{k: SCANNER_LEVELS for k in SCANNER_BASES}}
    for a in args.archetypes:
        for sweep in args.sweeps:
            jobs += [(a, sweep, level, s, tuple(args.verifiers))
                     for level in levels[sweep] for s in range(args.seeds)]
    print(f"Main sweeps: {len(jobs)} networks across {len(args.archetypes)} network types, "
          f"{args.workers} worker(s)")
    rows, calibration = run_jobs(jobs, args.workers)

    write_csv(out / "rows.csv", rows)
    summary = summarize(rows)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    (out / "calibration.json").write_text(json.dumps(calibration_report(calibration), indent=1))

    if not args.skip_ablation:
        n_ab = args.ablation_seeds or args.seeds
        conditions = [("monitoring", 0.5), ("adversarial", 0.2), ("adversarial", 0.4),
                      ("clustered", 0.2)]
        ab_jobs = [(a, sw, lv, s, ABLATION) for a in args.archetypes
                   for sw, lv in conditions for s in range(n_ab)]
        print(f"Ablation: {len(ab_jobs)} networks")
        ab_rows, _ = run_jobs(ab_jobs, args.workers)
        write_csv(out / "ablation_rows.csv", ab_rows)
        (out / "ablation.json").write_text(json.dumps(summarize(ab_rows), indent=1))

    print(f"\nDone. Results in {out}/")


if __name__ == "__main__":
    main()
