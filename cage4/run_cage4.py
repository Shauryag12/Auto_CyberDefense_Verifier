"""Run PUNCH's CAGE 4 agent (4th place) with and without the verifier.

Defender: PUNCH's "Analyse Restore v2" submission (github.com/PUNCH-Cyber/
cage-4-submissions): each zone's agent analyses its hosts round-robin and
restores any host where malware is found. A "faulty" copy also takes a
random valid action 15% of the time, standing in for an agent that makes
mistakes.

Modes:
  none     the agent alone
  naive    the verifier trusts confirmed malware only
  aware    ours (verifier_cage4.py)
  oracle   our rules applied to the true state: a Restore only if the
           attacker is on the host; a zone block never (it breaks green
           users' work, so it is escalated)

A blocked action becomes Sleep; a re-scan becomes Analyse on that host.
Every Restore and block that actually runs is graded against the true
state at that moment.

Usage (CAGE 4's own environment, see cage4/README.md):
  PYTHONPATH=<cage-challenge-4> PUNCH=<cage-4-submissions>/punch_analyse_restore_v2 \
      python -m cage4.run_cage4 --episodes 10 --steps 500 --out cage4/results
"""

import argparse
import json
import os
import random
import statistics
import sys
import time
from multiprocessing import Pool

from cage4.verifier_cage4 import CageVerifier4, parse, subnet_of

MODES = ("none", "naive", "aware", "oracle")
# also: "collect" (= none, but logs the evidence at every proposed Restore
# for calibrate.py) and "calibrated" (needs CAGE4_CALIB=<table.json>)
# Defenders:
#   punch    PUNCH's Analyse-Restore v2 (4th place, published -167.25)
#   faulty   punch, plus a random valid action FAULT_RATE of the time
#   jumpy    punch, but restores any host that raised an alert this step
#            without analysing it first: trigger-happy automation, a
#            realistic mistake rather than a random one
#   ppo      PUNCH's trained PPO agent (published -1113.1, would have placed
#            11th): a real learned policy with its own mistakes. Needs
#            PUNCH_PPO and runs in its own invocation, because both PUNCH
#            folders ship a module called fileinfo_wrapper.
AGENTS = ("punch", "faulty")
FAULT_RATE = float(os.environ.get("CAGE4_FAULT_RATE", "0.15"))


def make_env(seed, steps, agent_kind="punch"):
    from CybORG import CybORG
    from CybORG.Agents import SleepAgent, EnterpriseGreenAgent, FiniteStateRedAgent
    from CybORG.Simulator.Scenarios import EnterpriseScenarioGenerator
    sg = EnterpriseScenarioGenerator(blue_agent_class=SleepAgent, green_agent_class=EnterpriseGreenAgent,
                                     red_agent_class=FiniteStateRedAgent, steps=steps)
    cy = CybORG(sg, "sim", seed=seed)
    if agent_kind == "ppo":
        sys.path.insert(0, os.environ["PUNCH_PPO"])
        from fileinfo_wrapper import FileInfoEnv
        from blue_ppo_agent import BluePPOAgent
        from gymnasium.utils import seeding
        env = FileInfoEnv(cy, pad_spaces=True)
        agents = {f"blue_agent_{i}": BluePPOAgent(f"blue_agent_{i}", np_random=seeding.np_random(seed)[0])
                  for i in range(5)}
        return cy, env, agents
    sys.path.insert(0, os.environ["PUNCH"])
    from fileinfo_wrapper import FileInfoEnv
    from analyse_restore_agent import AnalyseRestoreAgent
    env = FileInfoEnv(cy, pad_spaces=False)
    agents = {f"blue_agent_{i}": AnalyseRestoreAgent(f"blue_agent_{i}") for i in range(5)}
    return cy, env, agents


def alerted_hosts(raw):
    return [h for h, v in raw.items() if isinstance(v, dict)
            and any(p.get("Connections") for p in v.get("Processes", []))]


def red_hosts(cy):
    st = cy.environment_controller.state
    return {h for h, host in st.hosts.items()
            if any(a.startswith("red") and s for a, s in host.sessions.items())}


def run_episode(agent_kind, mode, seed, steps):
    random.seed(seed)
    cy, env, agents = make_env(seed, steps, agent_kind)
    obs, _ = env.reset()
    labels = {ag: env._action_space[ag]["labels"] for ag in env.agents}
    index = {ag: {l: i for i, l in enumerate(ls)} for ag, ls in labels.items()}
    valid = {ag: [i for i, l in enumerate(ls) if not l.startswith(("[Invalid]", "[Padding]"))]
             for ag, ls in labels.items()}
    sleep = {ag: index[ag]["Sleep"] for ag in labels}
    if mode == "calibrated":
        cal = json.load(open(os.environ["CAGE4_CALIB"]))
        verifier = CageVerifier4("calibrated", table=cal["table"], threshold=cal["threshold"])
    elif mode in ("naive", "aware", "collect"):
        verifier = CageVerifier4("naive" if mode == "collect" else mode)
    else:
        verifier = None
    log, scans, prev_analysed = [], [], []   # collect mode: (evidence, needed); (analysed host was red, found)
    rng = random.Random(seed + 7)
    m = dict(score=0.0, restores=0, unneeded_restores=0, blocks=0, unneeded_blocks=0,
             blocked=0, rescans=0, disagreements=0, proposed_restores=0, proposed_blocks=0,
             bad_proposals=0, bad_proposals_stopped=0, good_proposals_stopped=0)

    for t in range(steps):
        truth = red_hosts(cy)
        red_zones = {subnet_of(h) for h in truth}
        acts = {}
        for ag, agent in agents.items():
            if ag not in env.agents:
                continue
            a = int(agent.get_action(obs[ag], env.action_space(ag)))
            if agent_kind == "faulty" and rng.random() < FAULT_RATE:
                a = rng.choice(valid[ag])
            elif agent_kind == "jumpy":
                for h in alerted_hosts(cy.get_observation(ag)):
                    if f"Restore {h}" in index[ag]:
                        a = index[ag][f"Restore {h}"]
                        break
            label = labels[ag][a]
            p = parse(label)
            gated = p[0] in ("Restore", "Block")
            if gated:
                needed = (p[1] in truth) if p[0] == "Restore" else (p[2] in red_zones)
                m["proposed_restores" if p[0] == "Restore" else "proposed_blocks"] += 1
                m["bad_proposals"] += not needed
                if mode == "oracle":
                    # Same rules as ours, but reading the true state: restore
                    # only an infected host; a zone block breaks green work,
                    # so it is never approved alone.
                    ok, sub = (needed if p[0] == "Restore" else False), None
                elif mode == "collect":
                    if p[0] == "Restore":
                        log.append((verifier.beliefs.evidence(p[1]), needed))
                    ok, sub = True, None
                elif verifier:
                    v = verifier.verify(label, lambda h, ag=ag: f"Analyse {h}" if f"Analyse {h}" in index[ag] else None)
                    ok, sub = v.approve, v.substitute
                    m["disagreements"] += v.disagreed
                else:
                    ok, sub = True, None
                if not ok:
                    m["blocked"] += 1
                    m["bad_proposals_stopped"] += not needed
                    m["good_proposals_stopped"] += needed
                    if sub:
                        m["rescans"] += 1
                        a = index[ag][sub]
                    else:
                        a = sleep[ag]
                    label, p = labels[ag][a], parse(labels[ag][a])
            if p[0] == "Restore":
                m["restores"] += 1
                m["unneeded_restores"] += p[1] not in truth
            elif p[0] == "Block":
                m["blocks"] += 1
                m["unneeded_blocks"] += p[2] not in red_zones
            if verifier and p[0] in ("Restore", "Analyse"):
                verifier.beliefs.note_action(p[0], p[1], t)
            acts[ag] = a
        analysed = [parse(labels[ag][a])[1] for ag, a in acts.items() if labels[ag][a].startswith("Analyse")]
        obs, rew, term, trunc, info = env.step(acts)
        m["score"] += statistics.mean(rew.values())
        if verifier:
            verifier.beliefs.update({ag: cy.get_observation(ag) for ag in env.agents}, t)
            if mode == "collect":
                # results of the previous step's Analyses arrive now
                scans += [(red, verifier.beliefs.h(h).last_confirmed == t) for h, red in prev_analysed]
                prev_analysed = [(h, h in truth) for h in analysed]
    if mode == "collect":
        m["log"], m["scans"] = log, scans
    return m


def job(args):
    agent_kind, mode, seed, steps = args
    return (agent_kind, mode), run_episode(agent_kind, mode, seed, steps)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--episodes", type=int, default=10)
    ap.add_argument("--steps", type=int, default=500)
    ap.add_argument("--workers", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--modes", nargs="+", default=list(MODES),
                    choices=list(MODES) + ["collect", "calibrated"])
    ap.add_argument("--agents", nargs="+", default=list(AGENTS), choices=["punch", "faulty", "jumpy", "ppo"])
    ap.add_argument("--out", default="cage4/results")
    ap.add_argument("--seed0", type=int, default=1000,
                    help="first seed; 1000 = the original runs, 2000 = design games, 3000 = held-out")
    a = ap.parse_args()
    jobs = [(ag, mode, a.seed0 + e, a.steps) for ag in a.agents for mode in a.modes for e in range(a.episodes)]
    res, t0 = {}, time.time()
    with Pool(a.workers) as pool:
        for i, (k, m) in enumerate(pool.imap_unordered(job, jobs), 1):
            res.setdefault(k, []).append(m)
            if i % 10 == 0:
                print(f"  {i}/{len(jobs)} episodes ({time.time() - t0:.0f}s)", flush=True)
    os.makedirs(a.out, exist_ok=True)
    logs = {f"{k[0]}|{k[1]}": [(x.pop("log"), x.pop("scans")) for x in ms if "log" in x] for k, ms in res.items()}
    if any(logs.values()):
        json.dump(logs, open(os.path.join(a.out, "evidence_log.json"), "w"))
    summary = []
    for (ag, mode), ms in sorted(res.items()):
        row = {"agent": ag, "mode": mode, "episodes": len(ms)}
        for key in ms[0]:
            vals = [x[key] for x in ms]
            row[key + "_mean"] = statistics.mean(vals)
            row[key + "_std"] = statistics.stdev(vals) if len(vals) > 1 else 0.0
        summary.append(row)
    json.dump(summary, open(os.path.join(a.out, "summary.json"), "w"), indent=1)
    json.dump({f"{k[0]}|{k[1]}": v for k, v in res.items()}, open(os.path.join(a.out, "episodes.json"), "w"))
    head = f"{'agent':8}{'mode':11}{'score':>9}{'±se':>7}{'restores':>9}{'unneeded':>9}{'blocks':>7}{'unneeded':>9}{'bad stopped':>12}{'good stopped':>13}{'rescans':>8}"
    lines = [head]
    for r in summary:
        se = r["score_std"] / max(1, r["episodes"]) ** 0.5
        bad = r["bad_proposals_mean"] or 1
        good = (r["proposed_restores_mean"] + r["proposed_blocks_mean"] - r["bad_proposals_mean"]) or 1
        lines.append(f"{r['agent']:8}{r['mode']:11}{r['score_mean']:9.1f}{se:7.1f}{r['restores_mean']:9.1f}"
                     f"{r['unneeded_restores_mean']:9.1f}{r['blocks_mean']:7.1f}{r['unneeded_blocks_mean']:9.1f}"
                     f"{100 * r['bad_proposals_stopped_mean'] / bad:11.0f}%{100 * r['good_proposals_stopped_mean'] / good:12.0f}%"
                     f"{r['rescans_mean']:8.1f}")
    open(os.path.join(a.out, "results_table.txt"), "w").write("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
