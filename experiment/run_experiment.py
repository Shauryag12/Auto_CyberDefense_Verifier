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
               at random, so things go missing on well-monitored hosts too
               (the case it is NOT built for).

Candidate actions come from the TRUE network (every host the attacker can
reach, and every real attack edge from a reachable host), so the action set
is the same whatever the verifier can see. That keeps the rates comparable
across the whole sweep.

Usage:
    python -m experiment.run_experiment --seeds 40 --out experiment/results
"""

import argparse
import csv
import json
import random
import statistics
import sys
import tempfile
from pathlib import Path

import networkx as nx

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from experiment.generate import generate, policies  # noqa: E402
from graphs.attack_graph import build_attack_graph  # noqa: E402
from models.action import Action  # noqa: E402
from models.environment import Environment  # noqa: E402
from models.knowledge import KnowledgeView  # noqa: E402
from models.verification_result import Decision  # noqa: E402
from tools.build_view import build_from_dicts  # noqa: E402
from verifier.pipeline import NaiveVerifier, OracleVerifier  # noqa: E402
from verifier.policy_engine import PolicyEngine  # noqa: E402
from verifier.uncertainity import UncertaintyAwareVerifier  # noqa: E402

VERIFIERS = ("naive", "cautious", "aware")


# ---------------------------------------------------------------------------
# One network
# ---------------------------------------------------------------------------

def degrade_view(view, fraction, rng):
    """Drop a fraction of observed relationships at random (adversarial sweep).

    This removes evidence without regard to how well the host is monitored, so
    the resulting blind spots can sit on hosts the verifier thinks it sees
    clearly. That breaks the assumption behind the confidence score, which is
    the point of this sweep.
    """
    if fraction <= 0:
        return view
    out = dict(view)
    for key in ("dependencies", "attack_paths"):
        items = list(view.get(key, []))
        keep = [it for it in items if rng.random() >= fraction]
        out[key] = keep
    return out


def load_setup(truth, view, tmpdir):
    """Materialise the dicts as files and load them through the real code path,
    so the experiment measures the shipping verifier, not a reimplementation."""
    d = Path(tmpdir)
    (d / "environment.json").write_text(json.dumps(truth))
    (d / "policies.json").write_text(json.dumps(policies()))
    (d / "verifier_view.json").write_text(json.dumps(view))
    env = Environment(d / "environment.json")
    policy = PolicyEngine(d / "policies.json")
    return env, policy, d / "verifier_view.json"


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


def run_network(truth, view, tmpdir):
    """Return per-verifier counts for one network."""
    env, policy, view_path = load_setup(truth, view, tmpdir)

    def fresh():
        return KnowledgeView.from_file(env, view_path)

    verifiers = {
        "oracle": OracleVerifier(env, policy),
        "naive": NaiveVerifier(env, policy, fresh()),
        "cautious": UncertaintyAwareVerifier(env, policy, fresh(), env, evidence_budget=0),
        "aware": UncertaintyAwareVerifier(env, policy, fresh(), env),
    }

    actions = candidate_actions(env)
    counts = {v: {"unsafe": 0, "needless": 0, "correct": 0, "rescans": 0} for v in VERIFIERS}

    for action in actions:
        truth_decision = verifiers["oracle"].verify(action).decision
        for name in VERIFIERS:
            result = verifiers[name].verify(action)
            verdict = result.decision
            if verdict == Decision.APPROVE and truth_decision != Decision.APPROVE:
                counts[name]["unsafe"] += 1
            elif verdict != Decision.APPROVE and truth_decision == Decision.APPROVE:
                counts[name]["needless"] += 1
            else:
                counts[name]["correct"] += 1
            counts[name]["rescans"] += len(getattr(result, "probes", []))

    for name in VERIFIERS:
        counts[name]["n_actions"] = len(actions)
    return counts


# ---------------------------------------------------------------------------
# Sweeps
# ---------------------------------------------------------------------------

def run_condition(sweep, level, seeds):
    """One point on a sweep, averaged over `seeds` networks. Returns a list of
    per-network rate rows."""
    rows = []
    for seed in range(seeds):
        rng = random.Random(10_000 * seed + int(level * 100))
        if sweep == "monitoring":
            truth, obs = generate(seed=seed, visibility=level)
            view = build_from_dicts(truth, obs)
        else:  # adversarial: full monitoring, then random drop
            truth, obs = generate(seed=seed, visibility=1.0)
            view = degrade_view(build_from_dicts(truth, obs), fraction=level, rng=rng)

        with tempfile.TemporaryDirectory() as tmp:
            counts = run_network(truth, view, tmp)

        for name in VERIFIERS:
            c = counts[name]
            n = c["n_actions"]
            rows.append({
                "sweep": sweep, "level": level, "seed": seed, "verifier": name,
                "n_actions": n,
                "unsafe": c["unsafe"], "needless": c["needless"], "correct": c["correct"],
                "rescans": c["rescans"],
                "unsafe_rate": 100.0 * c["unsafe"] / n,
                "needless_rate": 100.0 * c["needless"] / n,
                "accuracy": 100.0 * c["correct"] / n,
                "rescans_per_action": c["rescans"] / n,
            })
    return rows


def summarize(rows):
    """Aggregate per-network rows into mean +/- std per (sweep, level, verifier)."""
    groups = {}
    for r in rows:
        groups.setdefault((r["sweep"], r["level"], r["verifier"]), []).append(r)

    summary = []
    for (sweep, level, verifier), rs in sorted(groups.items()):
        def stat(field):
            vals = [r[field] for r in rs]
            return statistics.mean(vals), (statistics.stdev(vals) if len(vals) > 1 else 0.0)

        total_actions = sum(r["n_actions"] for r in rs)
        row = {
            "sweep": sweep, "level": level, "verifier": verifier,
            "networks": len(rs), "total_actions": total_actions,
            "unsafe_mean": stat("unsafe_rate")[0], "unsafe_std": stat("unsafe_rate")[1],
            "needless_mean": stat("needless_rate")[0], "needless_std": stat("needless_rate")[1],
            "accuracy_mean": stat("accuracy")[0], "accuracy_std": stat("accuracy")[1],
            "rescans_mean": stat("rescans_per_action")[0],
            # pooled percentages across every action in every network
            "unsafe_pooled": 100.0 * sum(r["unsafe"] for r in rs) / total_actions,
            "needless_pooled": 100.0 * sum(r["needless"] for r in rs) / total_actions,
        }
        summary.append(row)
    return summary


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--seeds", type=int, default=40, help="networks per level")
    parser.add_argument("--out", default="experiment/results")
    args = parser.parse_args()

    monitoring_levels = [1.0, 0.9, 0.8, 0.7, 0.6, 0.5, 0.4]
    adversarial_levels = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5]

    all_rows = []
    for level in monitoring_levels:
        print(f"monitoring visibility={level:.1f} ...", flush=True)
        all_rows += run_condition("monitoring", level, args.seeds)
    for level in adversarial_levels:
        print(f"adversarial hidden={level:.1f} ...", flush=True)
        all_rows += run_condition("adversarial", level, args.seeds)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    with open(out / "rows.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)

    summary = summarize(all_rows)
    with open(out / "summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    n_networks = args.seeds * (len(monitoring_levels) + len(adversarial_levels))
    print(f"\nDone. {n_networks} networks, {len(all_rows)} rows.")
    print(f"  {out/'rows.csv'}")
    print(f"  {out/'summary.json'}")


if __name__ == "__main__":
    main()
