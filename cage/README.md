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

30 episodes of 100 steps per setting. Scores are per episode (higher is
better, ± standard error). Charts: `results/cage_scores.png`,
`results/cage_mistakes.png`, `results/cage_harm.png`.

| Agent vs attacker | No verifier | Naive | Cautious | Aware (ours) | Perfect |
| --- | --: | --: | --: | --: | --: |
| Winning agent vs B_line | -35.5 ± 3.1 | **-195.6** ± 52.6 | -35.2 ± 3.1 | -35.2 ± 3.1 | -31.9 ± 2.8 |
| Winning agent vs Meander | -18.0 ± 0.8 | -18.6 ± 0.9 | -18.0 ± 0.8 | -18.0 ± 0.8 | -21.2 ± 1.3 |
| Faulty agent vs B_line | -101.9 ± 31.2 | **-351.7** ± 53.2 | -55.0 ± 8.5 | **-54.3** ± 8.2 | -52.7 ± 12.8 |
| Faulty agent vs Meander | -30.4 ± 1.8 | **-20.7** ± 1.3 | -28.8 ± 2.3 | -29.6 ± 2.3 | -25.2 ± 1.3 |

What this shows:

- **With a faulty agent against the fast attacker, the verifier nearly
  halves the damage.** The score goes from -101.9 to -54.3, almost matching
  the perfect verifier (-52.7). Unsafe approvals of Restores fall from 46%
  to 24%, and the attacker holds the operational server for 3.3 steps per
  episode instead of 7.5.
- **With the winning agent it does no harm.** Its scores are the same as
  the agent alone (-35.2 against -35.5, and -18.0 against -18.0). The agent
  rarely makes a harmful Restore, so there is little to catch.
- **A naive verifier that trusts the defender's table is a disaster.**
  Against B_line it scores -195.6 and -351.7, and the attacker holds the
  server for 15 to 35 steps. The table misses privilege escalation and
  forgets re-infections, and a verifier that believes it blocks exactly
  the Restores that matter.
- **Against the slow, wandering attacker, security-first costs
  availability.** With the faulty agent against Meander, the naive verifier
  scores best (-20.7 against our -29.6). It blocks more random Restores,
  and Meander rarely gets near the server, so blocking costs little. Ours
  treats hosts near the server as time-critical and lets those Restores
  through, which causes more critical outages (5.6 per episode against
  1.3). This is the honest trade-off of the design: tuned to stop a fast
  attacker, it pays in outages against a slow one.
- **Our verifier rarely re-scans or escalates:** at most 0.5 Analyse
  substitutions and 0.1 escalations per episode. Most decisions are settled by the
  three pictures agreeing or by the time-critical rule. An escalated
  action goes to a simulated analyst, who answers correctly after 3 steps.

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
   worse against Meander, so it was removed.

## Caveats

- **The agent scores lower here than Cardiff reported.** Against B_line
  over 100 steps it gets about -50, against their -13. Against Meander it
  matches (about -16 to -21). The policy is unsure in states it seems
  never to have seen in training, which points to a difference in the
  CybORG version. Cardiff's notes mention changes to the simulator's
  `Host.py` during training that we could not reproduce.
- **The service layer is ours, not CAGE's.**
- **The grading horizon is limited.** It looks 10 steps ahead with the
  defender idle afterwards, so it is a good but imperfect judge. The
  "perfect" verifier built on it is occasionally a little worse than no
  verifier.
- **CAGE 2 is small:** 13 hosts and one critical server.
