"""Run every verifier on many generated networks and record real rates.

For each network we ask every candidate action and compare each verifier's
verdict with the Oracle's (the Oracle sees the true network, so it is the
ground-truth answer). Two mistakes are counted:

  unsafe    approved something that really breaks a critical service or
            doesn't stop the attacker  (the dangerous failure)
  needless  blocked or escalated something that was actually safe
            (the wasteful failure)

We sweep two things independently:

  monitoring   visibility 1.0 -> 0.4: fewer hosts well monitored. Blind spots
               land on poorly-monitored hosts (the case the verifier is built
               for).
  adversarial  at full monitoring, drop a fraction of observed relationships
               at random, so things go missing on well-monitored hosts too.

and repeat both on six kinds of network (experiment/networks.py), so a
result can't just be a quirk of one network shape.

Verifiers compared:

  naive      trusts the map completely
  cautious   same uncertainty checks as aware, but may not re-scan
  aware_v1   the first design: doubt comes only from monitoring coverage
  aware      the current design: adds peer comparison, a learned miss rate
             and spot checks, so it can doubt a well-monitored host

Candidate actions come from the TRUE network (every host the attacker can
reach, and every real attack edge from a reachable host), so the action set
is the same whatever the verifier can see. That keeps the rates comparable
across the whole sweep.

Usage:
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

VERIFIERS = ("naive", "cautious", "aware_v1", "aware")

# Settings for each uncertainty-aware variant. Each fix can be switched off
# alone, which is how the ablation measures what each one is worth.
OFF = dict(peer_check=False, learn_miss_rate=False, spot_check=False)
VARIANTS = {
    "cautious": dict(evidence_budget=0),
    "aware_v1": dict(OFF),
    "aware": {},
    "aware_no_peer": dict(peer_check=False),
    "aware_no_learn": dict(learn_miss_rate=False),
    "aware_no_spot": dict(spot_check=False),
}
ABLATION = ("aware_v1", "aware_no_peer", "aware_no_learn", "aware_no_spot", "aware")

MONITORING_LEVELS = [1.0, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4]
ADVERSARIAL_LEVELS = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5]
CAL_BINS = 10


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


def run_network(truth, view, policy, tmpdir, names=VERIFIERS):
    """Per-verifier counts (and calibration pairs) for one network."""
    env, pol, view_path = load_setup(truth, view, tmpdir, policy)

    def fresh():
        return KnowledgeView.from_file(env, view_path)

    oracle = OracleVerifier(env, pol)
    verifiers = {}
    for name in names:
        if name == "naive":
            verifiers[name] = NaiveVerifier(env, pol, fresh())
        else:
            verifiers[name] = UncertaintyAwareVerifier(env, pol, fresh(), env, **VARIANTS[name])

    actions = candidate_actions(env)
    counts = {v: {"unsafe": 0, "needless": 0, "correct": 0, "rescans": 0,
                  "cal": [[0, 0] for _ in range(CAL_BINS)]} for v in names}

    for action in actions:
        truth_decision = oracle.verify(action).decision
        for name in names:
            result = verifiers[name].verify(action)
            verdict = result.decision
            c = counts[name]
            if verdict == Decision.APPROVE and truth_decision != Decision.APPROVE:
                c["unsafe"] += 1
                right = False
            elif verdict != Decision.APPROVE and truth_decision == Decision.APPROVE:
                c["needless"] += 1
                right = False
            else:
                c["correct"] += 1
                right = True
            c["rescans"] += len(getattr(result, "probes", []))
            # Calibration only counts decisions where confidence actually
            # decided something. When the three tiers agree, the unknowns
            # don't matter and the verifier answers without consulting
            # confidence, so a low score there says nothing about the call.
            conf = getattr(result, "confidence", None)
            gated = conf is not None and not result.rounds[-1]["status"].startswith("tiers agree")
            if gated:
                b = min(CAL_BINS - 1, int(conf * CAL_BINS))
                c["cal"][b][0] += 1
                c["cal"][b][1] += int(right)

    for name in names:
        counts[name]["n_actions"] = len(actions)
    return counts


# ---------------------------------------------------------------------------
# Jobs (one network each, so they can run in parallel)
# ---------------------------------------------------------------------------

def make_network(archetype, sweep, level, seed):
    rng = random.Random(10_000 * seed + int(level * 100))
    if sweep == "monitoring":
        truth, obs, policy = build_network(archetype, seed, visibility=level)
        view = build_from_dicts(truth, obs)
    else:  # adversarial: full monitoring, then random drop
        truth, obs, policy = build_network(archetype, seed, visibility=1.0)
        view = degrade_view(build_from_dicts(truth, obs), fraction=level, rng=rng)
    return truth, view, policy


def job(args):
    archetype, sweep, level, seed, names = args
    truth, view, policy = make_network(archetype, sweep, level, seed)
    with tempfile.TemporaryDirectory() as tmp:
        counts = run_network(truth, view, policy, tmp, names)

    rows, cal = [], {}
    for name in names:
        c = counts[name]
        n = c["n_actions"]
        rows.append({
            "archetype": archetype, "sweep": sweep, "level": level, "seed": seed,
            "verifier": name, "n_actions": n,
            "unsafe": c["unsafe"], "needless": c["needless"], "correct": c["correct"],
            "rescans": c["rescans"],
            "unsafe_rate": 100.0 * c["unsafe"] / n,
            "needless_rate": 100.0 * c["needless"] / n,
            "accuracy": 100.0 * c["correct"] / n,
            "rescans_per_action": c["rescans"] / n,
        })
        cal[name] = c["cal"]
    return rows, (sweep, cal)


def run_jobs(jobs, workers):
    rows, calibration = [], {}
    done, t0 = 0, time.time()
    with Pool(workers) as pool:
        for r, (sweep, cal) in pool.imap_unordered(job, jobs, chunksize=2):
            rows += r
            for name, bins in cal.items():
                acc = calibration.setdefault(sweep, {}).setdefault(
                    name, [[0, 0] for _ in range(CAL_BINS)])
                for i, (n, k) in enumerate(bins):
                    acc[i][0] += n
                    acc[i][1] += k
            done += 1
            if done % 50 == 0 or done == len(jobs):
                print(f"  {done}/{len(jobs)} networks ({time.time() - t0:.0f}s)", flush=True)
    return rows, calibration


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
            "needless_mean": stat("needless_rate")[0], "needless_std": stat("needless_rate")[1],
            "accuracy_mean": stat("accuracy")[0], "accuracy_std": stat("accuracy")[1],
            "rescans_mean": stat("rescans_per_action")[0],
            "unsafe_pooled": 100.0 * sum(r["unsafe"] for r in rs) / total_actions,
            "needless_pooled": 100.0 * sum(r["needless"] for r in rs) / total_actions,
        })
        summary.append(row)
    return summary


def calibration_report(calibration):
    """Expected calibration error per verifier: the average gap between how
    confident it said it was and how often it was actually right, weighted
    by how many decisions fell in each confidence band. Only decisions where
    the tiers disagreed are counted (see run_network)."""
    out = {}
    for sweep, by_name in calibration.items():
        for name, bins in by_name.items():
            total = sum(n for n, _ in bins)
            ece, table = 0.0, []
            for i, (n, k) in enumerate(bins):
                mid = (i + 0.5) / CAL_BINS
                acc = k / n if n else None
                table.append({"bin": f"{i / CAL_BINS:.1f}-{(i + 1) / CAL_BINS:.1f}",
                              "mid": mid, "decisions": n, "accuracy": acc})
                if n:
                    ece += (n / total) * abs(acc - mid)
            out.setdefault(sweep, {})[name] = {"ece": ece, "decisions": total, "bins": table}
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
    args = parser.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    jobs = []
    for a in args.archetypes:
        for level in MONITORING_LEVELS:
            jobs += [(a, "monitoring", level, s, VERIFIERS) for s in range(args.seeds)]
        for level in ADVERSARIAL_LEVELS:
            jobs += [(a, "adversarial", level, s, VERIFIERS) for s in range(args.seeds)]
    print(f"Main sweeps: {len(jobs)} networks across {len(args.archetypes)} network types, "
          f"{args.workers} worker(s)")
    rows, calibration = run_jobs(jobs, args.workers)

    write_csv(out / "rows.csv", rows)
    summary = summarize(rows)
    (out / "summary.json").write_text(json.dumps(summary, indent=1))
    (out / "calibration.json").write_text(json.dumps(calibration_report(calibration), indent=1))

    if not args.skip_ablation:
        n_ab = args.ablation_seeds or args.seeds
        conditions = [("monitoring", 0.5), ("adversarial", 0.2), ("adversarial", 0.4)]
        ab_jobs = [(a, sw, lv, s, ABLATION) for a in args.archetypes
                   for sw, lv in conditions for s in range(n_ab)]
        print(f"Ablation: {len(ab_jobs)} networks")
        ab_rows, _ = run_jobs(ab_jobs, args.workers)
        write_csv(out / "ablation_rows.csv", ab_rows)
        (out / "ablation.json").write_text(json.dumps(summarize(ab_rows), indent=1))

    print(f"\nDone. Results in {out}/")


if __name__ == "__main__":
    main()
