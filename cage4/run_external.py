"""Run the verifier on defenders and attackers other people built.

See cage4/external/PROTOCOL.md (written before any of these runs). The
verifier is the one from commit f9dcf28, unchanged.

Every game is measured two ways:
  - CAGE 4's score, plus our own count of restores and blocks, graded
    against the true state;
  - Kalaiah's reward breakdown (his decomposition_wrapper.py, unchanged):
    C_sec = attacker damage, C_col = damage the defender did to its own
    users, C_op = restore costs.

The gate works on CybORG action objects, so it treats every defender the
same way, whatever its wrapper: a stopped action becomes Sleep, and a
re-scan becomes Analyse on that host.

Paths (environment variables):
  KALAIAH = cage4-self-inflicted-dos checkout
  KEEP    = cybermonic/cage-4-submission checkout
  MULTI   = Multi-Adversary-CAGE4 checkout
  PUNCH, PUNCH_PPO as in run_cage4.py

  python -m cage4.run_external --defenders trigger_restore keep --reds fsr provocateur \
      --modes none aware oracle --episodes 30 --seed0 4000 --out cage4/external/results/x
"""

import argparse
import json
import os
import random
import statistics
import sys
import time
import warnings
from multiprocessing import Pool

from cage4.verifier_cage4 import CageVerifier4, parse, subnet_of

KALAIAH_DEFENDERS = {
    "trigger_restore": ("trigger_restore", {}),
    "threshold_1": ("threshold_n", {"threshold": 1}),
    "restore_block_0.15": ("restore_block", {"sensitivity": 0.15}),
    "restore_block_0.5": ("restore_block", {"sensitivity": 0.5}),
    "blocker": ("blocker", {"sensitivity": 1.0}),
    "decoy_first": ("decoy_first", {}),
}
MULTI_REDS = ["FSMultipleSwitchAgent1", "FSRedAgentCombined", "FSRedAgentDegrader",
              "FSRedAgentFailureTracker", "FSRedAgentImpacter", "FSRedAgentTargetA",
              "FSRedAgentTargetAOperational", "FSRedAgentTargetARestricted",
              "FSRedAgentTargetB", "FSRedAgentTargetBOperational", "FSRedAgentTargetBRestricted"]


def _paths():
    sys.path.insert(0, os.path.join(os.environ["KALAIAH"], "src"))


def red_class(red):
    from CybORG.Agents import FiniteStateRedAgent
    if red == "fsr":
        return FiniteStateRedAgent
    if red == "provocateur":
        from provocateur import ProvocateurRedAgent
        return ProvocateurRedAgent
    # one of the Multi-Adversary variants; append (not insert) so the
    # repo's own CybORG copy never shadows the real one
    if os.environ["MULTI"] not in sys.path:
        sys.path.append(os.environ["MULTI"])
    mod = __import__(red)
    return getattr(mod, red)


def label_of(action):
    """A CybORG action object as the label string the verifier reads."""
    name = type(action).__name__
    if name in ("Restore", "Analyse", "Remove", "DeployDecoy"):
        return f"{name} {action.hostname}"
    if name == "BlockTrafficZone":
        return f"BlockTrafficZone {action.to_subnet} <- {action.from_subnet}"
    return name


def build(defender, red, seed, steps):
    """Returns cyborg, metered env, and policy(obs) -> {agent: action index or object}."""
    _paths()
    from decomposition_wrapper import DecompositionWrapper, _inject_ray_stub_if_needed
    _inject_ray_stub_if_needed()
    from CybORG import CybORG
    from CybORG.Agents import SleepAgent, EnterpriseGreenAgent
    from CybORG.Simulator.Scenarios import EnterpriseScenarioGenerator
    sg = EnterpriseScenarioGenerator(blue_agent_class=SleepAgent, green_agent_class=EnterpriseGreenAgent,
                                     red_agent_class=red_class(red), steps=steps)
    cy = CybORG(sg, "sim", seed=seed)

    if defender in KALAIAH_DEFENDERS:
        from CybORG.Agents.Wrappers import BlueEnterpriseWrapper
        from heuristic_defenders import HeuristicDefender
        env = DecompositionWrapper(cy, BlueEnterpriseWrapper(cy))
        mode, kw = KALAIAH_DEFENDERS[defender]
        holder = {}

        def policy(obs):
            if "pol" not in holder:
                holder["pol"] = HeuristicDefender(env, mode=mode, sensitivity=kw.get("sensitivity", 1.0),
                                                  threshold=kw.get("threshold", 1), seed=seed)
            return holder["pol"].act()
        return cy, env, policy

    if defender == "keep":
        # KEEP's `models` folder has no __init__.py, so our repo's `models`
        # package would win the import. Hide our repo while importing KEEP.
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        saved = sys.path[:]
        sys.path[:] = [os.environ["KEEP"]] + [p for p in saved if os.path.abspath(p or ".") != here]
        from models.cage4 import load
        from wrapper.graph_wrapper import GraphWrapper
        sys.path[:] = saved
        agents = {f"blue_agent_{i}": load(os.path.join(os.environ["KEEP"], "weights", f"gnn_ppo-{i}.pt"))
                  for i in range(5)}

        class GatedGraphWrapper(GraphWrapper):
            gate = None   # set by run_episode

            def action_translator(self, agent_name, a_id):
                a = super().action_translator(agent_name, a_id)
                return self.gate(agent_name, a) if self.gate else a

        inner = GatedGraphWrapper(cy)
        env = DecompositionWrapper(cy, inner)
        env.keep_inner = inner

        def policy(obs):
            return {ag: agent.get_action(obs[ag], env.action_space(ag))
                    for ag, agent in agents.items() if ag in env.agents}
        return cy, env, policy

    if defender == "ppo":
        sys.path.insert(0, os.environ["PUNCH_PPO"])
        from fileinfo_wrapper import FileInfoEnv
        from blue_ppo_agent import BluePPOAgent
        from gymnasium.utils import seeding
        env = DecompositionWrapper(cy, FileInfoEnv(cy, pad_spaces=True))
        agents = {f"blue_agent_{i}": BluePPOAgent(f"blue_agent_{i}", np_random=seeding.np_random(seed)[0])
                  for i in range(5)}
    elif defender == "punch":
        sys.path.insert(0, os.environ["PUNCH"])
        from fileinfo_wrapper import FileInfoEnv
        from analyse_restore_agent import AnalyseRestoreAgent
        env = DecompositionWrapper(cy, FileInfoEnv(cy, pad_spaces=False))
        agents = {f"blue_agent_{i}": AnalyseRestoreAgent(f"blue_agent_{i}") for i in range(5)}
    else:
        raise ValueError(defender)

    def policy(obs):
        return {ag: int(agent.get_action(obs[ag], env.action_space(ag)))
                for ag, agent in agents.items() if ag in env.agents}
    return cy, env, policy


def red_hosts(cy):
    st = cy.environment_controller.state
    return {h for h, host in st.hosts.items()
            if any(a.startswith("red") and s for a, s in host.sessions.items())}


def run_episode(defender, red, mode, seed, steps):
    warnings.filterwarnings("ignore")
    random.seed(seed)
    from CybORG.Simulator.Actions import Sleep
    from CybORG.Simulator.Actions.AbstractActions import Analyse
    cy, env, policy = build(defender, red, seed, steps)
    obs, _ = env.reset()
    inner = getattr(env, "keep_inner", env.env)
    space = inner._action_space
    labels = {ag: space[ag]["labels"] for ag in env.agents}

    if mode == "calibrated":
        cal = json.load(open(os.environ.get("CAGE4_CALIB", "cage4/calibration.json")))
        verifier = CageVerifier4("calibrated", table=cal["table"], threshold=cal["threshold"])
    elif mode in ("naive", "aware"):
        verifier = CageVerifier4(mode)
    else:
        verifier = None
    m = dict(restores=0, unneeded_restores=0, blocks=0, unneeded_blocks=0, blocked=0, rescans=0,
             proposed_restores=0, proposed_blocks=0, bad_proposals=0,
             bad_proposals_stopped=0, good_proposals_stopped=0)
    st = {"t": 0, "truth": set(), "zones": set()}

    def gate(ag, action):
        """Check one proposed action; return the action to run."""
        label = label_of(action)
        p = parse(label)
        if p[0] in ("Restore", "Block"):
            truth, zones = st["truth"], st["zones"]
            needed = (p[1] in truth) if p[0] == "Restore" else (p[2] in zones)
            m["proposed_restores" if p[0] == "Restore" else "proposed_blocks"] += 1
            m["bad_proposals"] += not needed
            if mode == "oracle":
                ok, sub = (needed if p[0] == "Restore" else False), None
            elif mode == "noblock":
                # simple baseline: refuse every zone block, allow every restore
                ok, sub = p[0] != "Block", None
            elif verifier:
                v = verifier.verify(label, lambda h, ag=ag: f"Analyse {h}" if f"Analyse {h}" in labels[ag] else None)
                ok, sub = v.approve, v.substitute
            else:
                ok, sub = True, None
            if not ok:
                m["blocked"] += 1
                m["bad_proposals_stopped"] += not needed
                m["good_proposals_stopped"] += needed
                if sub:
                    m["rescans"] += 1
                    action = Analyse(session=0, agent=ag, hostname=sub.split(" ", 1)[1])
                else:
                    action = Sleep()
                label, p = label_of(action), parse(label_of(action))
            if p[0] == "Restore":
                m["restores"] += 1
                m["unneeded_restores"] += p[1] not in truth
            elif p[0] == "Block":
                m["blocks"] += 1
                m["unneeded_blocks"] += p[2] not in zones
        if verifier and p[0] in ("Restore", "Analyse"):
            verifier.beliefs.note_action(p[0], p[1], st["t"])
        return action

    keep = hasattr(env, "keep_inner")
    if keep:
        env.keep_inner.gate = gate
    for t in range(steps):
        st["t"] = t
        st["truth"] = red_hosts(cy)
        st["zones"] = {subnet_of(h) for h in st["truth"]}
        acts = policy(obs)
        if not keep:   # index-based defenders: turn into action objects and gate here
            acts = {ag: gate(ag, space[ag]["actions"][a]) for ag, a in acts.items()}
        obs, rew, term, trunc, info = env.step(acts)
        if verifier:
            verifier.beliefs.update({ag: cy.get_observation(ag) for ag in env.agents}, t)
        if all(term.get(a, False) or trunc.get(a, False) for a in env.agents):
            break
    s = env.summary()
    m.update(score=s["true_reward"], C_sec=s["C_sec"], C_col=s["C_col"], C_op=s["C_op"],
             C_policy=s["C_policy"], meter_err=s["consistency_max_abs_err"])
    return m


def job(args):
    defender, red, mode, seed, steps = args
    try:
        return (defender, red, mode, seed), run_episode(defender, red, mode, seed, steps)
    except Exception as e:   # recorded, never silently dropped
        import traceback
        return (defender, red, mode, seed), {"crash": repr(e), "tb": traceback.format_exc()[-1500:]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--defenders", nargs="+", required=True)
    ap.add_argument("--reds", nargs="+", default=["fsr"])
    ap.add_argument("--modes", nargs="+", default=["none", "noblock", "naive", "aware", "calibrated", "oracle"])
    ap.add_argument("--episodes", type=int, default=30, help="per attacker; for 'multi' per variant")
    ap.add_argument("--steps", type=int, default=500)
    ap.add_argument("--seed0", type=int, default=4000)
    ap.add_argument("--workers", type=int, default=2)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    reds = []
    for r in a.reds:
        reds += MULTI_REDS if r == "multi" else [r]
    # the same seeds for every mode, so results pair up game by game
    jobs = [(d, r, mode, a.seed0 + e, a.steps) for d in a.defenders for r in reds
            for e in range(a.episodes) for mode in a.modes]
    os.makedirs(a.out, exist_ok=True)
    path = os.path.join(a.out, "games.json")
    # resumable: games already in games.json are kept, not rerun
    rows = json.load(open(path)) if os.path.exists(path) else []
    have = {(r["defender"], r["red"], r["mode"], r["seed"]) for r in rows if "crash" not in r}
    rows = [r for r in rows if "crash" not in r]
    jobs = [j for j in jobs if j[:4] not in have]
    print(f"{len(have)} games already done, {len(jobs)} to run", flush=True)
    t0, done = time.time(), 0
    with Pool(a.workers, maxtasksperchild=1) as pool:
        for key, m in pool.imap_unordered(job, jobs):
            rows.append({"defender": key[0], "red": key[1], "mode": key[2], "seed": key[3], **m})
            done += 1
            if done % 4 == 0 or done == len(jobs):
                print(f"  {done}/{len(jobs)} games ({time.time() - t0:.0f}s)", flush=True)
                json.dump(rows, open(path, "w"))
    json.dump(rows, open(path, "w"))
    crashes = [r for r in rows if "crash" in r]
    print(f"crashes: {len(crashes)}")
    for r in crashes[:3]:
        print(r["defender"], r["red"], r["mode"], r["seed"], r["tb"])
    # quick table
    from collections import defaultdict
    g = defaultdict(list)
    for r in rows:
        if "crash" not in r:
            g[(r["defender"], r["red"] if r["red"] in ("fsr", "provocateur") else "multi", r["mode"])].append(r)
    print(f"{'defender':20}{'red':13}{'mode':11}{'n':>4}{'score':>10}{'C_sec':>9}{'C_col':>9}{'C_op':>8}"
          f"{'restores':>9}{'unneed':>7}{'blocks':>7}{'bad stop':>9}{'good stop':>10}")
    for (d, r, mode), rs in sorted(g.items()):
        f = lambda k: statistics.mean(x[k] for x in rs)
        bad = sum(x["bad_proposals_stopped"] for x in rs) / max(1, sum(x["bad_proposals"] for x in rs))
        good_n = sum(x["proposed_restores"] + x["proposed_blocks"] - x["bad_proposals"] for x in rs)
        good = sum(x["good_proposals_stopped"] for x in rs) / max(1, good_n)
        print(f"{d:20}{r:13}{mode:11}{len(rs):4}{f('score'):10.1f}{f('C_sec'):9.1f}{f('C_col'):9.1f}{f('C_op'):8.1f}"
              f"{f('restores'):9.1f}{f('unneeded_restores'):7.1f}{f('blocks'):7.1f}{bad:9.0%}{good:10.0%}")


if __name__ == "__main__":
    main()
