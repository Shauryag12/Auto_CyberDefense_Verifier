# The verifier on CybORG CAGE Challenge 2

Everything else in this project runs on networks we generate ourselves. This
folder tests the verifier in a public cyber-defense simulator, against a
real trained defender agent proposing the actions.

- **Simulator:** [CybORG, CAGE Challenge 2](https://github.com/cage-challenge/cage-challenge-2)
  (MIT licence). It has 13 hosts in three subnets, two scripted attackers
  (B_line, which heads straight for the operational server, and Meander,
  which spreads widely), and a defender that sees only a partial,
  delayed table of what is happening.
- **Agent:** the CAGE 2 winner from Cardiff University
  ([repo](https://github.com/john-cardiff/-cyborg-cage-2), MIT licence,
  John Hannay). Its two trained models and wrappers are in `vendor/cardiff/`.
  `cardiff_agent.py` is a NumPy port, so PyTorch isn't needed.

## Setup (separate from the main project's Python)

CybORG needs Python 3.10 or 3.11 and an old version of `gym`, so it gets
its own environment:

```bash
git clone https://github.com/cage-challenge/cage-challenge-2.git ../cage-challenge-2
python3.11 -m venv .venv-cage          # or: uv venv -p 3.10 .venv-cage
source .venv-cage/bin/activate
pip install -r cage/requirements-cage.txt
pip install -e ../cage-challenge-2/CybORG
python -m cage.run_cage --episodes 30 --steps 100   # ~30 min on 2 cores
python -m cage.plot_cage
```

**Which simulator version.** The CAGE 2 repository got two bug fixes after
the leaderboard closed (commits `3ead7fd` and `9421c8e`, August 2022): one
let exploits on User3 and User4 work, one stopped the first observation
counting as a scan. Both make B_line stronger. The main results use the
current, fixed version. To reproduce the leaderboard's game instead:

```bash
git -C ../cage-challenge-2 checkout 606813b      # "CC2 final leader board"
python -m cage.run_cage --episodes 30 --out cage/results_challenge_version
python -m cage.plot_cage --results cage/results_challenge_version
git -C ../cage-challenge-2 checkout main
```

The main project's tests (`python -m pytest`) don't need CybORG.
`tests/test_cage.py` checks the verifier's CAGE rules and the agent loader
on their own.

## How it works

Every step, the agent proposes an action and the verifier decides whether
it runs (`run_cage.py`).

- **What gets checked.** In CAGE only Restore has side effects: it wipes a
  host (evicting the attacker), takes it offline and costs a point. Analyse,
  Remove and decoys cost nothing. Blocking a harmless action can't help, so
  only Restores are gated.
- **The verifier's map** is built only from what the defender sees (the
  blue table), with the same three pictures as the main verifier
  (`verifier_cage.py`):
  - *known* is the table as it stands.
  - *possible* is the best guess. A host showing "User" that hasn't been
    analysed since the exploit is probably fully controlled by now, because
    the attacker escalates quickly and escalation is invisible to monitoring.
  - *worst case* assumes every doubt goes against us. Hidden escalation, a
    host the attacker was just probing, a host compromised recently but
    reset to "clean" by a Restore, and the "attacker next door" (a host one
    step closer to the server than a compromised one) are all assumed
    compromised.
- **Re-scan** runs Analyse on the host in doubt *instead of* the proposed
  action. That costs a real turn while the attacker keeps moving.
- **Time-critical hosts.** Near the operational server, and with the
  attacker likely next door, the verifier doesn't stop to check. It acts on
  the worst case, because waiting is the bigger risk.
- **Blocked actions** fall back to the agent's next-best allowed action,
  the way a safety shield does in safe reinforcement learning.
- **Our addition: a service layer.** CAGE has no model of which services
  depend on which hosts. `verifier_cage.py` adds a small one: operations
  run on Op_Server0 and go through Enterprise2, staff log in through
  Enterprise0 or 1, and the security team needs the Defender host. This
  gives a Restore an operational cost to reason about.

**Grading.** Each proposed Restore is graded by what it actually achieves.
The simulator is copied and the next 10 steps are played with and without
the Restore (and with a Remove instead). A Restore that doesn't raise the
score is "not worth it". A worthwhile Restore that takes down a critical
service when a Remove would have done the same job should have gone to a
human.

**Agents.**
- *cardiff* is the winning agent as is.
- *faulty* is the same agent, but 15% of the time it proposes a random
  Remove or Restore instead. It stands in for a buggy or confused agent,
  which is the case a verifier exists for.

**Verifiers.**
- *none* runs the agent alone.
- *naive* trusts the table.
- *cautious* uses the uncertainty checks but never re-scans.
- *aware* is ours.
- *oracle* knows the true state. It isn't available in practice and shows
  how much there is to gain.

## Results

30 episodes of 100 steps per setting. Scores are per episode (closer to zero
is better, ± standard error). Charts: `results/cage_scores.png`,
`results/cage_mistakes.png`, `results/cage_harm.png`.

**Current simulator** (`results/`):

| Agent vs attacker | No verifier | Naive | Cautious | Aware (ours) | Perfect |
| --- | --: | --: | --: | --: | --: |
| Winning agent vs B_line | -35.5 ± 3.1 | **-195.6** ± 52.6 | -35.2 ± 3.1 | -35.2 ± 3.1 | -31.9 ± 2.8 |
| Winning agent vs Meander | -18.0 ± 0.8 | -18.6 ± 0.9 | -18.0 ± 0.8 | -18.0 ± 0.8 | -21.2 ± 1.3 |
| Faulty agent vs B_line | -101.9 ± 31.2 | **-351.7** ± 53.2 | -46.6 ± 5.3 | **-48.1** ± 5.0 | -52.7 ± 12.8 |
| Faulty agent vs Meander | -30.4 ± 1.8 | **-20.7** ± 1.3 | -26.4 ± 2.2 | -26.8 ± 2.2 | -25.2 ± 1.3 |

**Leaderboard-era simulator** (`results_challenge_version/`):

| Agent vs attacker | No verifier | Naive | Cautious | Aware (ours) | Perfect |
| --- | --: | --: | --: | --: | --: |
| Winning agent vs B_line | -13.9 ± 0.8 | **-120.0** ± 49.2 | -13.9 ± 0.8 | -13.9 ± 0.8 | -13.7 ± 0.7 |
| Winning agent vs Meander | -18.0 ± 0.8 | -18.6 ± 0.9 | -18.0 ± 0.8 | -18.0 ± 0.8 | -21.2 ± 1.3 |
| Faulty agent vs B_line | -60.8 ± 27.3 | **-111.4** ± 41.3 | -22.2 ± 2.9 | **-22.7** ± 2.9 | -19.0 ± 3.1 |
| Faulty agent vs Meander | -30.2 ± 1.8 | **-20.7** ± 1.3 | -26.4 ± 2.2 | -26.8 ± 2.2 | -25.3 ± 1.3 |

What this shows:

- **With a faulty agent against the fast attacker, the verifier more than
  halves the damage.** On the current simulator the score goes from -101.9
  to -48.1. On the leaderboard version it goes from -60.8 to -22.7, close
  to the perfect verifier (-19.0). The attacker holds the operational
  server for 1.0 steps per episode instead of 7.5 (current) and 0.2
  instead of 5.0 (leaderboard version).
- **The agent's score now matches the paper.** On the leaderboard version
  the winning agent scores -13.9 against B_line and -18.0 against Meander;
  Cardiff reported -13.2 and -16.3. The earlier gap (-35.5) is the two
  post-leaderboard bug fixes, not our port: the original PyTorch agent and
  our NumPy port score identically (-41.5 on the same 30 games).
- **With the winning agent it does no harm.** Scores match the agent alone
  in every setting.
- **A naive verifier that trusts the defender's table is a disaster** on
  both versions (-195.6 and -351.7 on the current one, -120.0 and -111.4 on
  the leaderboard one). The table misses privilege escalation and forgets
  re-infections, and a verifier that believes it blocks exactly the
  Restores that matter.
- **Against the slow, wandering attacker the naive verifier still scores
  best** (-20.7 against our -26.8). It blocks more random Restores, and
  Meander rarely gets near the server, so blocking costs little. Ours is
  tuned to stop a fast attacker. The gap is smaller than before (-29.6).
- **Cautious and aware are now almost tied.** Most decisions are settled
  by the three pictures agreeing or by the time-critical rule, so the
  re-scan option rarely makes a difference here (at most 1.1 Analyse
  substitutions per episode).
- **Outages: most of them are worth it.** With the faulty agent against
  B_line, our verifier lets through more critical-service outages than the
  agent alone (12.3 against 7.3 Restores per episode), but only 1.3 of them
  are Restores that weren't worth doing. The rest are the agent's
  next-best choice after a block, usually restoring the host the attacker
  actually holds.

### What changed in this version

- **Stricter urgency two steps from the server** (`strict_urgency`, on by
  default). A diagnosis of 10 games showed 44 of 51 unneeded approvals came
  from the time-critical rule. Two steps from the server, it counted a
  compromised neighbour as urgency, and B_line almost always holds a
  workstation, so nearly every enterprise Restore was waved through. Now
  only the host's own state makes it urgent there; one step from the
  server it is still always urgent. Effect on the current simulator:
  faulty vs B_line -54.3 → -48.1, unsafe approvals 24.2% → 11.9%, server
  held 3.3 → 1.0 steps; faulty vs Meander -29.6 → -26.8.
- **Fairer grading.** When the verifier swaps in a different Restore (a
  fallback, or the analyst's late answer), that Restore is now graded with
  its own counterfactual. Before, it was graded by the proposed action's
  answer, which overcounted "Restores not worth it". New counters:
  `substitute_restores` and `needless_critical_outages`.

## What we learned building it

These are findings too, not just bugs:

1. **Blocking "useless" actions can be dangerous.** The first version
   blocked Removes on hosts the table showed as clean. The attacker walked
   straight to the server. The agent had learned to Remove a host at the
   exact moment an exploit landed, before the table showed anything. A
   blocked action becomes Sleep, which is never better than a harmless
   action, so only actions with side effects should be gated.
2. **Waiting has a price.** The verifier first escalated, or paused to
   Analyse, a Restore of Enterprise2, the gateway to the server. The
   attacker used that single turn to take the server. The original design
   priced the cost of acting, not the cost of waiting. Near the crown
   jewel, the cost of waiting dominates.
3. **The defender's table forgets.** After a Restore the table shows the
   host as clean, and the attacker often comes straight back without the
   monitoring noticing. The worst-case picture has to remember recent
   compromise and assume the attacker may be next door.
4. **Blocking without a fallback stalls the agent.** A trained agent
   re-proposes the same blocked action every turn. Falling back to its
   next-best allowed action fixes this.
5. **Even one re-scan can be too slow right next to the server.** In one
   episode the verifier spent a single turn analysing Enterprise2 while the
   table showed nothing, and the attacker took the server that turn. One
   hop from the server it now never pauses; two hops away it pauses only
   if the attacker isn't likely next door.
6. **A rule that sounds right can be wrong.** "Don't restore a workstation
   if the attacker keeps an equally close foothold on User0" made results
   worse against Meander, so it was removed. So did two later ideas:
   never restoring low-value workstations (faulty vs Meander fell to -48.6:
   those Restores were needed), and never falling back to another Restore
   after a block (faulty vs B_line fell to -116: the substitute Restores
   are mostly right).
7. **Check the simulator before blaming the agent.** The agent scored far
   worse than its paper. Running the original PyTorch agent next to our
   port gave identical scores, which pointed to the simulator: two bug
   fixes made after the leaderboard closed explain the whole gap.

## Caveats

- **Two simulator versions.** The current one includes two bug fixes made
  after the leaderboard. On it the winning agent scores -35.5 against
  B_line; on the leaderboard version it scores -13.9, matching its paper.
  We report both.
- **The service layer is ours, not CAGE's.**
- **The grading horizon is limited.** It looks 10 steps ahead with the
  defender idle afterwards, so it is a good but imperfect judge. The
  "perfect" verifier built on it is occasionally worse than no verifier,
  and on the current simulator ours beats it against B_line (-48.1 against
  -52.7). Read it as a strong reference, not a ceiling.
- **CAGE 2 is small:** 13 hosts and one critical server.
