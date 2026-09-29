"""Compare four verifiers on the same candidate actions.

  ORACLE     full ground truth: what REALLY happens (never available in practice)
  NAIVE      partial map, treated as if it were complete
  CAUTIOUS   partial map + uncertainty tiers, but never gathers evidence
  AWARE      partial map + uncertainty tiers + confidence + re-scans (ours)

Run:  python main.py            (reasoning trace + comparison table)
      python main.py --verbose  (also print the full oracle report per action)
"""

import argparse
import json
from pathlib import Path

from graphs.dependency_graph import build_dependency_graph
from models.action import Action
from models.environment import Environment
from models.knowledge import KnowledgeView
from models.verification_result import Decision
from verifier.pipeline import Verifier
from verifier.policy_engine import PolicyEngine
from verifier.uncertainity import UncertaintyAwareVerifier

DATA_DIR = Path(__file__).parent / "data"


def build_verifiers(data_dir=DATA_DIR):
    environment = Environment(data_dir / "environment.json")
    policy = PolicyEngine(data_dir / "policies.json")
    view = KnowledgeView.from_file(environment, data_dir / "verifier_view.json")
    true_deps = build_dependency_graph(environment)

    return {
        "oracle": Verifier(environment, policy),
        "naive": Verifier(environment, policy, dependency_graph=view.possible_graph()),
        "cautious": UncertaintyAwareVerifier(
            Verifier(environment, policy), view, true_deps, evidence_budget=0
        ),
        "aware": UncertaintyAwareVerifier(Verifier(environment, policy), view, true_deps),
    }


def outcome_label(verdict, truth):
    """How a verifier's verdict compares with what really happens."""
    if verdict == Decision.APPROVE and truth != Decision.APPROVE:
        return "UNSAFE"
    if verdict != Decision.APPROVE and truth == Decision.APPROVE:
        return "needless"
    return "ok"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    verifiers = build_verifiers()

    with open(DATA_DIR / "test_cases.json") as file:
        test_cases = json.load(file)

    rows = []
    for case in test_cases:
        action = Action.from_dict(case["action"])
        results = {name: v.verify(action) for name, v in verifiers.items()}

        print("=" * 78)
        print(case["name"])
        print("=" * 78)
        if args.verbose:
            print("[ORACLE: full ground truth]")
            print(results["oracle"].summary())
            print()
        print("[UNCERTAINTY-AWARE reasoning]")
        print(results["aware"].summary())
        print()

        rows.append((action, results))

    # ------------------------------------------------------------------
    print("=" * 78)
    print("COMPARISON   (UNSAFE = approved but really harmful;")
    print("              needless = blocked/escalated but really safe)")
    print("=" * 78)
    header = (f"{'Action':<44}{'Oracle':<10}{'Naive':<20}"
              f"{'Cautious':<20}{'Aware (ours)'}")
    print(header)
    print("-" * (len(header) + 12))

    tally = {name: {"UNSAFE": 0, "needless": 0} for name in ("naive", "cautious", "aware")}

    for action, results in rows:
        truth = results["oracle"].decision
        cells = []
        for name in ("naive", "cautious", "aware"):
            verdict = results[name].decision
            label = outcome_label(verdict, truth)
            if label in tally[name]:
                tally[name][label] += 1
            cells.append(f"{verdict.value} ({label})")
        print(f"{str(action):<44}{truth.value:<10}{cells[0]:<20}{cells[1]:<20}{cells[2]}")

    print()
    print(f"{'':<54}{'Naive':<20}{'Cautious':<20}{'Aware (ours)'}")
    for label, text in (("UNSAFE", "Unsafe approvals"), ("needless", "Needless escalations")):
        counts = [str(tally[n][label]) for n in ("naive", "cautious", "aware")]
        print(f"{text:<54}{counts[0]:<20}{counts[1]:<20}{counts[2]}")


if __name__ == "__main__":
    main()
