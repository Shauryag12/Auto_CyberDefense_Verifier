# The verifier on CybORG CAGE Challenge 4

CAGE 4 (Kiely et al., AAAI 2025) is much bigger than CAGE 2: four networks
and nine security zones, five defender agents each guarding its own zones,
green users whose work the defenders must not break, and mission phases.
This is a first port of the verifier to it.

## Setup

CAGE 4 needs its own environment (Python 3.11):

```bash
git clone https://github.com/cage-challenge/cage-challenge-4.git
git clone https://github.com/PUNCH-Cyber/cage-4-submissions.git
python3.11 -m venv .venv-cage4 && source .venv-cage4/bin/activate
pip install -r cage-challenge-4/Requirements.txt "pyarrow<16"
export PYTHONPATH=$PWD/cage-challenge-4:$PWD/auto_cyber_d_verifier   # adjust paths
export PUNCH=$PWD/cage-4-submissions/punch_analyse_restore_v2
python -m cage4.run_cage4 --episodes 20 --steps 500 --out cage4/results
```

(`pip install -e` of CAGE 4 didn't make `CybORG` importable here; adding
the repository to `PYTHONPATH` works. `pyarrow<16` keeps Ray compatible
with NumPy 1.26.)

## What is tested

**Defender.** PUNCH's "Analyse Restore v2" submission, which placed 4th in the
challenge (published score -167.25). Each zone's agent
analyses its hosts round-robin and restores any host where malware is
found. It needs no trained weights. A **faulty** copy also takes a random
valid action 15% of the time.

**What the verifier gates.** The two actions that can do damage:

- *Restore h* wipes and rebuilds a host. It removes the attacker, but the
  host is offline meanwhile.
- *BlockTrafficZone dst <- src* stops traffic between two zones. It can cut
  the attacker off, but every green user whose work crosses that route
  fails for as long as the block stays.

The verifier is a central service that reads all five defenders'
observations. Per host it knows monitoring alerts, malware confirmed by
Analyse, and when the host was last analysed and restored. It never reads
the true state.

**Three pictures** of "is the attacker on this host?": *known* (malware
confirmed since the last restore), *possible* (or an alert in the last 10
steps), *worst* (or the host hasn't been analysed for 25 steps while a
neighbour in its zone shows activity).

- Restore: if the pictures agree, decide. If they disagree, re-scan:
  Analyse that host first instead of restoring it.
- Zone block: it always breaks legitimate traffic, so it is escalated, not
  approved. There is no analyst in this harness, so an escalated block
  doesn't run.

**Modes.** `none` (agent alone), `naive` (trusts confirmed malware only,
no impact check), `aware` (ours), `oracle` (our rules applied to the true
state). Every Restore and block that actually runs is graded against the
true state at that moment.

## Results

20 games of 500 steps per setting. Score per game (closer to zero is
better, ± standard error). Full table: `results/results_table.txt`.
The "ours" rows everywhere were re-run after the re-scan fix described
under *More tests* (the `episodes.json` files still hold the older
per-game "aware" numbers; the tables are current).

| Defender | No verifier | Naive | **Ours** | Oracle (true state) |
| --- | --: | --: | --: | --: |
| PUNCH's agent | -167.2 ± 10.4 | -167.2 ± 10.4 | **-167.2** ± 10.4 | -167.2 ± 10.4 |
| Faulty agent | -2,072.4 ± 150.8 | -565.1 ± 64.1 | **-243.7** ± 15.3 | -234.1 ± 15.3 |

What happens inside a faulty-agent game, on average:

| | No verifier | Naive | **Ours** | Oracle |
| --- | --: | --: | --: | --: |
| Restores run | 105.5 | 51.1 | 48.9 | 59.0 |
| ...of which the attacker wasn't on the host | 47.5 | 1.2 | 1.6 | 0.0 |
| Zone blocks run | 54.0 | 5.2 | 0.0 | 0.0 |
| Re-scans (Analyse instead of Restore) | 0 | 0 | 21.3 | 0 |
| Harmful proposals stopped | 0% | 98% | 97% | 100% |

- **PUNCH's agent reproduces its published score exactly** (-167.2 against
  -167.25), and the verifier never changes it.
- **With the faulty agent, ours cuts the damage by 88%** (-2,072 to -244)
  and is within noise of the oracle that reads the true state (-234). The naive
  checker gets less than half as far (-565), because it lets through
  zone blocks whenever malware is confirmed in the source zone, and those
  blocks keep failing green users' work.
- **The re-scans pay off.** When the pictures disagree about a host, ours
  analyses it instead of restoring it straight away (about 20 times a
  game). It ends up running nearly as few Restores as the naive checker,
  with almost no unneeded ones (1.6 per game).
- "Good proposals stopped" is high for every verifier (40% to 56%) because
  it counts zone blocks with the attacker really in the source zone; by
  the impact rule those are escalated, and stopping them is what scores
  best.

## More tests

Three more ways to stress the verifier, with the same harness.

![More tests](results_more.png)

### 1. How many mistakes the agent makes (fault-rate sweep)

The faulty agent takes a random valid action 5%, 15% or 30% of the time.
20 games each.

| Fault rate | No verifier | Naive | **Ours** | Oracle |
| --- | --: | --: | --: | --: |
| 5% | -1,182.7 ± 135.9 | -226.9 ± 28.5 | **-197.2** ± 14.0 | -182.2 ± 10.4 |
| 15% | -2,072.4 ± 150.8 | -565.1 ± 64.1 | **-243.7** ± 15.3 | -234.1 ± 15.3 |
| 30% | -3,293.6 ± 203.6 | -1,255.2 ± 105.6 | **-497.4** ± 52.7 | -443.1 ± 38.2 |

Ours removes 83%, 88% and 85% of the damage, and stays close to the
oracle at every rate. The naive checker falls further behind as mistakes
grow, because it lets more zone blocks through (0.7, 5.2, 23.4 per game).

### 2. A realistic mistake: the "jumpy" agent

Random actions are an easy kind of mistake. The jumpy agent is PUNCH's
agent with a common automation bug: it restores any host that raises a
monitoring alert, without analysing it first. 20 games.

| | No verifier | Naive | **Ours** | Oracle |
| --- | --: | --: | --: | --: |
| Score | -364.0 ± 13.4 | -198.4 ± 12.6 | **-192.8** ± 12.0 | -188.9 ± 10.6 |
| Restores run | 237.6 | 49.0 | 49.6 | 77.7 |
| ...unneeded | 150.9 | 0.0 | 0.0 | 0.0 |

Ours stops every needless restore and lands within noise of the oracle.

**This test found a bug.** The first run scored -226, worse than naive.
When an alert came in, the verifier re-scanned the host (right), the scan
came back clean, but the alert was still showing. When the agent asked to
restore again a step later, the verifier was inside its "don't re-scan
again yet" window and fell back to the worried guess, approving about 18
needless restores a game. The fix: once the host has been re-scanned, the
re-scan's answer decides (`verifier_cage4.py`, test
`test_a_clean_rescan_decides_even_while_the_alert_lingers`). After the fix
the other settings moved only within noise (15% faults: -235 to -244;
30%: -525 to -497; 5%: unchanged).

### 3. A trained agent: PUNCH's PPO policy

PUNCH also submitted a reinforcement-learning agent (PPO, published score
-1,113). It's a real learned policy with its own habits, not a rule-based
agent with mistakes added. It needs Python 3.10 and Ray 2.10 (see
*Setup* below). It is about 13 times slower to run, so 8 games each.

| | No verifier | Naive | **Ours** | Oracle |
| --- | --: | --: | --: | --: |
| Score | -861.1 ± 69.9 | -5,362.1 ± 279.2 | **-2,216.2** ± 278.5 | -813.8 ± 162.8 |
| Restores run | 258.5 | 11.1 | 32.4 | 65.4 |
| ...unneeded | 190.4 | 0.2 | 0.4 | 0.0 |
| Correct proposals stopped | 0% | 91% | 77% | 13% |

**Here the verifier makes things worse**, and that's the most important
result in this folder. The PPO agent restores a lot (258 a game, 74%
unneeded), but many of its restores are right, and blocking them leaves
the attacker in place. That costs far more than the needless restores do.

Why ours stops correct restores (one 200-step diagnostic game, every
stopped restore classified by what the verifier knew):

- Most stopped *correct* restores were on hosts whose last alert was more
  than 10 steps old and with no confirmed malware. The verifier re-scanned,
  and **Analyse found nothing even though the attacker was there.** In
  CAGE 4 the attacker often holds a session without dropping a file
  Analyse can see.
- So the verifier's assumption "a clean re-scan means a clean host" is
  wrong here. The re-scan has poor recall. That's exactly the imperfect
  scanner case we model on the generated networks (`scan_recall`), but the
  CAGE 4 port doesn't use it yet.
- And in CAGE 4 a needless restore is cheap next to a missed one. The
  verifier treats every disagreement as "hold off", which is right when a
  wrong action is expensive, not when inaction is.

The faulty and jumpy agents didn't show this because PUNCH's base agent
only restores after confirmed malware. Its correct restores always come
with evidence the verifier can see.

What might fix it (written before we tried; section 4 tests the first idea):

1. Treat a clean Analyse as weak evidence (scanner recall below 1), as on
   the generated networks.
2. Weigh the cost of holding off: for a cheap, reversible action like a
   Restore, approve when the *possible* or *worst* picture says the
   attacker may be there, and save the hold-off for actions that break
   services (blocks).

### 4. Trying to fix it, tested on fresh games

We tried the first fix above. The rule was to tune only on design games
and then report whatever happened on games the tuning never saw.

**What changed (`--modes calibrated`).** Ours assumed that a clean
re-scan means a clean host. Calibrated mode doesn't assume anything. For
each proposed Restore it reads a short description of the evidence:

- confirmed malware or not;
- how old the latest alert is;
- whether a re-scan came back clean since that alert;
- whether a neighbour in the zone is active;
- whether the host is stale.

It looks that description up in a table of how often the attacker was
really there. Then it approves if the chance is at least a threshold,
re-scans if it hasn't yet, and otherwise holds off.

**How it was tuned.**

1. **Table** (`cage4/calibrate.py`): built from 20 design games (seeds
   2000–2004, 5 each for punch, faulty, jumpy and PPO), with each agent
   counted equally. Thin cells fall back to a coarser description.
2. **Threshold** (`cage4/select_threshold.py`): chosen from 0.3, 0.5 and
   0.7 on 5 more design games per agent (seeds 2005–2009). The rule was
   fixed before any run: pick the lowest average of (score with verifier ÷
   score with none) over faulty, jumpy and PPO. It chose **0.3**.
3. **Test:** 20 fresh games per agent, seeds 3000–3019, never used above.

**What we measured along the way.**

- **Analyse misses most attackers in CAGE 4.** On hosts the attacker
  really held, Analyse found malware in 18% (punch), 23% (faulty), 16%
  (jumpy) and 46% (PPO) of scans.
  - In CAGE 4 the attacker often holds a session without leaving a file
    Analyse can see.
  - An Analyse's result also only arrives one step after the action. An
    early version of this work read it too soon. That bug is fixed, and
    every number here is from after the fix.
- **Most restores proposed without confirmed malware are unneeded.**
  Without confirmed malware, the attacker was really there for only
  20–48% of the proposed restores, depending on alert age. With confirmed
  malware it was there 97–100% of the time. There were too few clean
  re-scans to learn much from: 16 cases had a recent alert followed by a
  clean scan, and the attacker was there in 4% of them.

**Results on the fresh games** (seeds 3000+, 20 games each, ± standard
error):

| Agent | No verifier | Naive | Ours | Calibrated | Oracle |
| --- | --: | --: | --: | --: | --: |
| PUNCH (strong) | -147.2 ± 6.6 | -147.2 | -147.2 | -147.2 | -147.2 |
| Faulty 15% | -2,270.4 ± 167.9 | -496.6 ± 76.9 | **-214.8** ± 14.2 | -258.9 ± 14.1 | -233.9 ± 14.8 |
| Jumpy | -341.4 ± 11.7 | -188.3 ± 14.5 | -199.0 ± 15.3 | -237.8 ± 15.8 | -162.3 ± 8.3 |
| PPO | -1,082.5 ± 72.0 | – | -2,304.8 ± 181.7 | **-1,010.1** ± 68.0 | -611.1 ± 59.7 |

What this shows, honestly:

- **Ours holds up on fresh games for rule-based agents.** It cuts the
  faulty agent's damage by about 90%. It beats the one-step oracle there,
  because the oracle only checks one action at a time while ours also
  re-scans first. For the strong agent the verifier changes nothing, so
  it costs nothing.
- **Calibrated removes the harm to PPO, but adds no benefit.** Ours
  made PPO much worse: it lost to no verifier in all 20 games, by 1,222 ±
  179 points on average. Calibrated is level with no verifier: +72 ± 112
  points (paired by game), better in 11 of 20 games. That difference is
  within noise. The oracle shows there is still about 470 points to gain.
- **Calibrated is worse than ours on the faulty and jumpy agents.** A
  threshold of 0.3 lets through restores that ours stopped. The rule
  picked one threshold for all agents, and no single value suits both
  kinds.
- **So the PPO problem is only half solved:** no harm, but no gain. The verifier only helps when the
  agent's correct actions come with evidence the verifier can see. PPO's
  often don't, because Analyse misses most attackers in this environment.
  A better detector, or a verifier that uses the same signals PPO
  learned, would be needed. We report this as a limitation, not a tuning
  problem.

Rerun it (takes several hours, mostly the PPO games):

```bash
# design: collect evidence, build the table, sweep the threshold
python -m cage4.run_cage4 --modes collect --agents punch faulty jumpy --episodes 5 --seed0 2000 --out cage4/design/rule
python -m cage4.run_cage4 --modes collect --agents ppo --episodes 5 --seed0 2000 --out cage4/design/ppo   # in the PPO venv
python -m cage4.calibrate cage4/design/rule cage4/design/ppo --out cage4/design/t0.3.json --threshold 0.3
#   ...the same for 0.5 and 0.7, then a calibrated + none sweep on --seed0 2005 into cage4/design/sweep_*
python -m cage4.select_threshold cage4/design          # writes cage4/calibration.json
# held-out
CAGE4_CALIB=cage4/calibration.json python -m cage4.run_cage4 --seed0 3000 --agents punch faulty jumpy \
    --modes none naive aware calibrated oracle --out cage4/heldout_rule
```

Run the earlier tests:

```bash
uv python install 3.10 && uv venv -p 3.10 .venv-ppo && source .venv-ppo/bin/activate
uv pip install -r cage-challenge-4/Requirements.txt "ray[rllib]==2.10.0" "torch==2.2.0" "pyarrow<16"
export PUNCH_PPO=$PWD/cage-4-submissions/punch_file_info_ppo
python -m cage4.run_cage4 --agents ppo --episodes 8 --steps 500 --out cage4/results_ppo
```

Other runs: `--agents jumpy --out cage4/results_jumpy`, and
`CAGE4_FAULT_RATE=0.05 python -m cage4.run_cage4 --agents faulty --out cage4/results_fault05`.

### Why no simulated analyst

We considered adding an analyst who reviews escalated actions. The only
action ours escalates is a zone block, and the oracle (which knows the
truth) never approves one, because in CAGE 4 green traffic dominates the
score. A correct analyst would decline them too, so the results would be
identical.

## What we learned porting it

1. **The impact check is half the verifier, and in CAGE 4 it is the half
   that matters most.** The first port only asked "is the attacker
   there?". It let through about 25 zone blocks per game, and because a
   block stays in place and keeps failing green users' work, each cost
   about 40 points: the faulty agent scored -1,672 (10 games). A
   "security-only" oracle that knew exactly where the attacker was did even
   worse (-2,113). Adding the verifier's usual rule (an action that breaks
   legitimate services is escalated, not approved) took the faulty agent to
   -235 (-244 after the re-scan fix below; same within noise).
2. **A good agent leaves nothing to fix.** Every Restore PUNCH's agent
   proposes follows confirmed malware, so the verifier never blocks one.
   Its score is identical with and without the verifier.

## Caveats

- **No analyst.** Escalated actions simply don't run. A real analyst
  would occasionally approve a block, which could help or hurt.
- **The faulty agent is synthetic:** random valid actions. The jumpy and
  PPO tests above add a realistic mistake and a real trained agent; the
  PPO test shows the verifier can hurt an agent whose correct actions rest
  on evidence the verifier can't see.
- **Re-scans here are real CAGE actions** (Analyse), so they cost a turn,
  unlike on the generated networks.
- **20 games per setting, 500 steps each.** CAGE 4 scores vary a lot from
  game to game; the standard errors are in the table.
- **The block rule is blunt.** "Never approve a zone block alone" is right
  for CAGE 4's reward, where green work dominates. A network where cutting
  a route is cheap would need a finer impact estimate.
