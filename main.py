"""Evaluate the verifiers on a scenario, in two parts.

Scenarios live in data/scenarios/<name>/:
  demo        10 hosts, hand-built, every blind spot placed deliberately.
              Good for explaining the idea; too convenient to prove anything.
  enterprise  40-host production-style network. The verifier's map is built
              by simulating real monitoring tools (tools/build_view.py), and
              test actions are generated from several attacker footholds, so
              nobody hand-picks what the verifier gets tested on.

PART A: one decision at a time. Every candidate action is judged by four
verifiers from the same starting knowledge:
    ORACLE    sees the real network (the answer key, impossible in practice)
    NAIVE     trusts the observed map as if it were complete
    CAUTIOUS  knows the map has holes, but never gathers evidence
    AWARE     knows the map has holes and investigates before deciding (ours)

PART B: a whole incident through the gateway. Approved actions really run,
the network changes, and what the verifier learns carries forward.

Run:  python main.py                          enterprise, both parts
      python main.py --scenario demo          the small explainer network
      python main.py --part a --all           every row, not just disagreements
      python main.py --verbose                also print oracle reports
"""

import argparse
import json
from pathlib import Path

from models.action import Action
from models.environment import Environment
from models.knowledge import KnowledgeView
from models.verification_result import Decision
from verifier.executor import SimulatedExecutor
from verifier.gateway import VerificationGateway
from verifier.pipeline import NaiveVerifier, OracleVerifier
from verifier.policy_engine import PolicyEngine
from verifier.uncertainity import UncertaintyAwareVerifier

SCENARIOS = Path(__file__).parent / "data" / "scenarios"
LINE = "=" * 110
VERIFIERS = ("naive", "cautious", "aware")


def scenario_dir(name):
    return SCENARIOS / name


def load(name="demo"):
    d = scenario_dir(name)
    return Environment(d / "environment.json"), PolicyEngine(d / "policies.json")


def fresh_view(env, name="demo"):
    return KnowledgeView.from_file(env, scenario_dir(name) / "verifier_view.json")


def build_verifiers(env, policy, name="demo"):
    """Each verifier gets its own copy of the map. A re-scan by one of them
    must not quietly help another, or the comparison would be unfair."""
    return {
        "oracle": OracleVerifier(env, policy),
        "naive": NaiveVerifier(env, policy, fresh_view(env, name)),
        "cautious": UncertaintyAwareVerifier(env, policy, fresh_view(env, name), env, evidence_budget=0),
        "aware": UncertaintyAwareVerifier(env, policy, fresh_view(env, name), env),
    }


def grade(verdict, truth):
    """The two ways a gatekeeper fails, and they aren't equally bad.

    UNSAFE    it let through an action that really causes harm or doesn't
              really stop the attacker. This is what makes autonomy dangerous.
    needless  it stopped an action that was actually fine. Less dangerous,
              but every one costs analyst time and slows the response, which
              is the very thing autonomy is supposed to fix.
    """
    if verdict == Decision.APPROVE and truth != Decision.APPROVE:
        return "UNSAFE"
    if verdict != Decision.APPROVE and truth == Decision.APPROVE:
        return "needless"
    return "ok"


def candidate_cases(env, name):
    """Hand-written cases if the scenario has them, otherwise generated ones.

    Generated actions come from the OBSERVED map, because that's all a real
    agent would have to go on. If the agent can't see a route, it won't think
    to block it, and that's part of what's being tested.
    """
    d = scenario_dir(name)
    if (d / "test_cases.json").exists():
        return [
            {"name": c["name"], "foothold": env.attacker_start,
             "action": Action.from_dict(c["action"]), "expected": c.get("expected")}
            for c in json.loads((d / "test_cases.json").read_text())
        ]

    spec = json.loads((d / "footholds.json").read_text())
    observed = fresh_view(env, name)
    cases = []
    for foothold in spec["footholds"]:
        actions = [Action("ISOLATE_HOST", foothold)]
        for claim in observed.claims.values():
            if claim.kind == "attack" and claim.key[0] == foothold:
                nxt = claim.key[1]
                actions += [Action("BLOCK_CONNECTION", nxt, source=foothold), Action("ISOLATE_HOST", nxt)]
        actions += [Action.from_dict(a) for a in spec.get("extra_actions", [])]
        seen = set()
        for a in actions:
            if a not in seen:
                seen.add(a)
                cases.append({"name": f"[{foothold}] {a}", "foothold": foothold, "action": a, "expected": None})
    return cases


# ---------------------------------------------------------------------------
# Part A
# ---------------------------------------------------------------------------

def evaluate(env, policy, name):
    """Run every verifier on every candidate. Returns rows for reporting and tests."""
    rows = []
    for case in candidate_cases(env, name):
        env_f = env.with_attacker(case["foothold"])
        verifiers = build_verifiers(env_f, policy, name)
        results = {k: v.verify(case["action"]) for k, v in verifiers.items()}
        rows.append((case, results))
    return rows


def run_part_a(env, policy, name, show_all=False, verbose=False):
    rows = evaluate(env, policy, name)
    print(LINE)
    print(f"PART A: {len(rows)} candidate actions on '{name}'"
          f"  (UNSAFE = approved but harmful or ineffective; needless = stopped but actually safe)")
    print(LINE)

    tally = {n: {"UNSAFE": 0, "needless": 0, "ok": 0, "rescans": 0} for n in VERIFIERS}
    shown = 0
    for case, results in rows:
        truth = results["oracle"].decision
        grades = {n: grade(results[n].decision, truth) for n in VERIFIERS}
        for n in VERIFIERS:
            tally[n][grades[n]] += 1
            tally[n]["rescans"] += len(getattr(results[n], "probes", []))

        if show_all or any(g != "ok" for g in grades.values()):
            shown += 1
            cells = "  ".join(f"{n}={results[n].decision.value}({grades[n]})" for n in VERIFIERS)
            print(f"{case['name']:<52} oracle={truth.value:<9} {cells}")
            if verbose:
                print(results["aware"].summary())
                print()

    if not show_all:
        print(f"({shown} rows where at least one verifier was wrong; --all shows every row)")

    print()
    print(f"{'':<34}{'Naive':>12}{'Cautious':>12}{'Aware (ours)':>16}")
    for key, text in (("ok", "Correct decisions"), ("UNSAFE", "Unsafe approvals"),
                      ("needless", "Needless escalations"), ("rescans", "Targeted re-scans used")):
        print(f"{text:<34}" + "".join(f"{tally[n][key]:>{w}}" for n, w in zip(VERIFIERS, (12, 12, 16))))
    print()
    return tally


# ---------------------------------------------------------------------------
# Part B
# ---------------------------------------------------------------------------

def build_gateway(kind, env, policy, name="demo"):
    view = fresh_view(env, name)
    verifier = (NaiveVerifier(env, policy, view) if kind == "naive"
                else UncertaintyAwareVerifier(env, policy, view, env))
    return VerificationGateway(verifier, SimulatedExecutor(env), view, env, policy)


def run_part_b(env, policy, name):
    spec = json.loads((scenario_dir(name) / "incident_timeline.json").read_text())
    env = env.with_attacker(spec.get("foothold", env.attacker_start))
    actions = [Action.from_dict(a) for a in spec["actions"]]

    print(LINE)
    print(f"PART B: FULL INCIDENT ON '{name}' starting at {env.attacker_start}"
          "  (actions really run; learning carries forward)")
    print(LINE)

    stats = {}
    for kind in ("naive", "aware"):
        gateway = build_gateway(kind, env, policy, name)
        print(f"\n--- {kind.upper()} verifier ---")
        for action in actions:
            rec = gateway.submit(action)
            extra = f", {rec.rescans_before_decision} re-scan(s) first" if rec.rescans_before_decision else ""
            print(f" {rec.step}. {rec.action:<44} {rec.decision}{extra}")
            if rec.queued_for_human:
                print(f"      -> sent to a human: {rec.reasons[0]}")
            if rec.decision == "REJECT":
                print(f"      -> rejected: {rec.reasons[0]}")
            if rec.executed:
                print(f"      -> executed. Post-check: {rec.discrepancy}")
            if rec.rolled_back:
                print("      -> ROLLED BACK: unexpected critical outage")
            for item in rec.learned:
                print(f"      -> map repaired from the mistake: {item}")

        log = gateway.audit_log
        stats[kind] = {
            "Outages caused (unpredicted)": sum("unexpected outage" in r.discrepancy for r in log),
            "Ineffective actions executed": sum("attacker still reaches" in r.discrepancy for r in log),
            "Rollbacks needed": sum(r.rolled_back for r in log),
            "Escalated to a human": sum(r.queued_for_human for r in log),
            "Actions executed": sum(r.executed for r in log),
            "Re-scans before deciding": sum(r.rescans_before_decision for r in log),
        }

    print()
    print(f"{'':<40}{'Naive':<15}{'Aware (ours)'}")
    for key in stats["naive"]:
        print(f"{key:<40}{stats['naive'][key]:<15}{stats['aware'][key]}")
    print()
    return stats


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", default="enterprise",
                        choices=sorted(p.name for p in SCENARIOS.iterdir() if p.is_dir()))
    parser.add_argument("--part", choices=["a", "b"])
    parser.add_argument("--all", action="store_true", help="show every Part A row")
    parser.add_argument("--verbose", action="store_true", help="show reasoning traces")
    args = parser.parse_args()

    env, policy = load(args.scenario)
    if args.part in (None, "a"):
        run_part_a(env, policy, args.scenario, args.all, args.verbose)
    if args.part in (None, "b"):
        run_part_b(env, policy, args.scenario)


if __name__ == "__main__":
    main()
