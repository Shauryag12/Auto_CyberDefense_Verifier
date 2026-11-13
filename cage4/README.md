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

| Defender | No verifier | Naive | **Ours** | Oracle (true state) |
| --- | --: | --: | --: | --: |
| PUNCH's agent | -167.2 ± 10.4 | -167.2 ± 10.4 | **-167.2** ± 10.4 | -167.2 ± 10.4 |
| Faulty agent | -2,072.4 ± 150.8 | -565.1 ± 64.1 | **-235.3** ± 14.0 | -234.1 ± 15.3 |

What happens inside a faulty-agent game, on average:

| | No verifier | Naive | **Ours** | Oracle |
| --- | --: | --: | --: | --: |
| Restores run | 105.5 | 51.1 | 49.4 | 59.0 |
| ...of which the attacker wasn't on the host | 47.5 | 1.2 | 1.9 | 0.0 |
| Zone blocks run | 54.0 | 5.2 | 0.0 | 0.0 |
| Re-scans (Analyse instead of Restore) | 0 | 0 | 20.1 | 0 |
| Harmful proposals stopped | 0% | 98% | 97% | 100% |

- **PUNCH's agent reproduces its published score exactly** (-167.2 against
  -167.25), and the verifier never changes it.
- **With the faulty agent, ours cuts the damage by 89%** (-2,072 to -235)
  and matches the oracle that reads the true state (-234). The naive
  checker gets less than half as far (-565), because it lets through
  zone blocks whenever malware is confirmed in the source zone, and those
  blocks keep failing green users' work.
- **The re-scans pay off.** When the pictures disagree about a host, ours
  analyses it instead of restoring it straight away (about 20 times a
  game). It ends up running nearly as few Restores as the naive checker,
  with almost no unneeded ones (1.9 per game).
- "Good proposals stopped" is high for every verifier (40% to 56%) because
  it counts zone blocks with the attacker really in the source zone; by
  the impact rule those are escalated, and stopping them is what scores
  best.

## What we learned porting it

1. **The impact check is half the verifier, and in CAGE 4 it is the half
   that matters most.** The first port only asked "is the attacker
   there?". It let through about 25 zone blocks per game, and because a
   block stays in place and keeps failing green users' work, each cost
   about 40 points: the faulty agent scored -1,672 (10 games). A
   "security-only" oracle that knew exactly where the attacker was did even
   worse (-2,113). Adding the verifier's usual rule (an action that breaks
   legitimate services is escalated, not approved) took the faulty agent to
   -235.
2. **A good agent leaves nothing to fix.** Every Restore PUNCH's agent
   proposes follows confirmed malware, so the verifier never blocks one.
   Its score is identical with and without the verifier.

## Caveats

- **No analyst.** Escalated actions simply don't run. A real analyst
  would occasionally approve a block, which could help or hurt.
- **The faulty agent is synthetic:** random valid actions, 15% of the
  time. A trained agent's mistakes would be less random.
- **Re-scans here are real CAGE actions** (Analyse), so they cost a turn,
  unlike on the generated networks.
- **20 games per setting, 500 steps each.** CAGE 4 scores vary a lot from
  game to game; the standard errors are in the table.
- **The block rule is blunt.** "Never approve a zone block alone" is right
  for CAGE 4's reward, where green work dominates. A network where cutting
  a route is cheap would need a finer impact estimate.
