import json
from pathlib import Path

from models.action import Action
from models.environment import Environment
from verifier.pipeline import Verifier
from verifier.policy_engine import PolicyEngine

DATA_DIR = Path(__file__).parent / "data"


def main():
    environment = Environment(DATA_DIR / "environment.json")
    policy = PolicyEngine(DATA_DIR / "policies.json")
    verifier = Verifier(environment, policy)

    with open(DATA_DIR / "test_cases.json") as file:
        test_cases = json.load(file)

    rows = []
    for case in test_cases:
        action = Action.from_dict(case["action"])
        result = verifier.verify(action)

        print("=" * 64)
        print(case["name"])
        print("=" * 64)
        print(result.summary())
        print()

        rows.append((str(action), result))

    # Side-by-side comparison of every candidate action
    print("=" * 64)
    print("SUMMARY")
    print("=" * 64)
    print(f"{'Action':<42}{'Paths':>8}{'Crit':>6}  Decision")
    for action_text, result in rows:
        paths = f"{result.paths_before}->{result.paths_after}"
        crit = len(result.critical_services_affected)
        print(f"{action_text:<42}{paths:>8}{crit:>6}  {result.decision.value}")


if __name__ == "__main__":
    main()
