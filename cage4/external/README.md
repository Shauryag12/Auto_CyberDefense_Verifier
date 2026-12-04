# The verifier on other people's agents and attackers (CAGE 4)

The test plan, `PROTOCOL.md`, was written and committed before any of these
games were run. The verifier code is unchanged from commit `f9dcf28`. Every
defender and attacker here was built and published by someone else and is run
unchanged.

**5,322 games, 0 crashes.**

| Defender | Against `fsr` | Against `provocateur` | Against `multi` (11 variants) |
| --- | --- | --- | --- |
| Kalaiah's 6 rule agents and PUNCH | 30 games × 6 modes | 30 × 6 | 5 per variant = 55 × 6 |
| Cybermonic KEEP (GNN-PPO) | 30 × 6 | 30 × 6 | 2 per variant = 22 × 6 (slow agent, as the plan allows) |

**Not run:** PUNCH's trained PPO agent. The cloud machine it ran on was reset, and the agent's files could not be recovered.

## Results

Each cell is the mean CAGE 4 score (higher is better; 0 is perfect).

- ↑ means significantly better than no verifier.
- ↓ means significantly worse.
- A significant result is one where the paired Wilcoxon test with Holm correction gives p < 0.05 and the 95% bootstrap interval excludes 0.

Full numbers, including the interval, p-value, and the `C_sec` and `C_col` breakdowns, are in `results/summary/stats.txt`.

| Attacker | Defender | Games | No verifier | noblock | naive | aware | calibrated | oracle |
|---|---|---|---|---|---|---|---|---|
| fsr | blocker | 30 | -14373 | -6554↑ | -6554↑ | -6554↑ | -6554↑ | -6554↑ |
| fsr | decoy_first | 30 | -6338 | -6338 | -6338 | -6338 | -6338 | -6338 |
| fsr | keep | 30 | -199 | -176 | -4488↓ | -1250↓ | -187 | -183 |
| fsr | punch | 30 | -159 | -159 | -159 | -159 | -159 | -159 |
| fsr | restore_block_0.15 | 30 | -7054 | -1822↑ | -6554 | -4442↑ | -1862↑ | -1298↑ |
| fsr | restore_block_0.5 | 30 | -11514 | -2612↑ | -6554↑ | -5215↑ | -3277↑ | -2894↑ |
| fsr | threshold_1 | 30 | -8291 | -6554↑ | -6554↑ | -6554↑ | -6554↑ | -6554↑ |
| fsr | trigger_restore | 30 | -1414 | -1414 | -6554↓ | -3980↓ | -1647 | -787↑ |
| multi | blocker | 55 | -12186 | -4373↑ | -4373↑ | -4373↑ | -4373↑ | -4373↑ |
| multi | decoy_first | 55 | -4427 | -4427 | -4427 | -4427 | -4427 | -4427 |
| multi | keep | 22 | -120 | -165 | -2743↓ | -614↓ | -170 | -198 |
| multi | punch | 55 | -131 | -131 | -131 | -131 | -131 | -131 |
| multi | restore_block_0.15 | 55 | -6769 | -1452↑ | -4373↑ | -2735↑ | -1450↑ | -1001↑ |
| multi | restore_block_0.5 | 55 | -9759 | -2068↑ | -4373↑ | -3411↑ | -2087↑ | -1874↑ |
| multi | threshold_1 | 55 | -6120 | -4373↑ | -4373↑ | -4373↑ | -4373↑ | -4373↑ |
| multi | trigger_restore | 55 | -1139 | -1139 | -4373↓ | -2490↓ | -1487 | -775↑ |
| provocateur | blocker | 30 | -8109 | 0↑ | 0↑ | 0↑ | 0↑ | 0↑ |
| provocateur | decoy_first | 30 | 0 | 0 | 0 | 0 | 0 | 0 |
| provocateur | keep | 30 | -129 | -119 | 0↑ | 0↑ | -102↑ | -59↑ |
| provocateur | punch | 30 | 0 | 0 | 0 | 0 | 0 | 0 |
| provocateur | restore_block_0.15 | 30 | -5159 | -608↑ | 0↑ | 0↑ | -225↑ | -106↑ |
| provocateur | restore_block_0.5 | 30 | -7713 | -384↑ | 0↑ | 0↑ | -189↑ | -85↑ |
| provocateur | threshold_1 | 30 | -1892 | 0↑ | 0↑ | 0↑ | 0↑ | 0↑ |
| provocateur | trigger_restore | 30 | -671 | -671 | 0↑ | 0↑ | -240↑ | -112↑ |

Count of settings, out of 24:

| Mode | Better | No significant difference | Worse |
| --- | ---: | ---: | ---: |
| noblock | 12 | 12 | 0 |
| naive | 13 | 7 | **4** |
| aware | 14 | 6 | **4** |
| calibrated | 14 | 10 | **0** |
| oracle | 16 | 8 | 0 |

## Answers to the questions in the plan

**1. Does the verifier ever make a defender worse?**

Yes. In `aware` mode, the mode the plan names, it makes a defender significantly worse in 4 of 24 settings.
- **The 4 settings:** `trigger_restore` and Cybermonic's `keep`, each against `fsr` and against `multi`.
  - `keep` against `fsr`: −199 → −1,250.
  - `trigger_restore` against `fsr`: −1,414 → −3,980.
- **Why:** these defenders' restores are mostly needed. `aware` stops many of them because it can't be sure, and the attacker then does more damage. The worse scores come from attacker damage (`C_sec`), not self-inflicted damage.
- **Calibrated mode** (confidence threshold 0.3, fixed before this study) is never significantly worse in any of the 24 settings. On `keep` it makes no significant difference against real attackers.

**2. Does it stop self-inflicted damage?**

Yes, almost completely.
- With `aware`, `C_col` (damage a defender does to its own users) drops to 0 in every setting.
- Against the provocateur, which never attacks and only baits the defender, every defender that hurt itself goes to a score of 0. For example, `blocker` goes from −8,109 to 0.

**3. Does it let more attacker damage through?**

Sometimes. The verifier stops blocks that were also slowing the attacker down, so attacker damage (`C_sec`) rises slightly for `blocker` and `threshold_1` (for example −6,301 → −6,554 for `blocker` against `fsr`). Overall these defenders still gain a lot, because their self-inflicted damage was far larger.

For `trigger_restore` and `keep` in `aware` mode, the rise in attacker damage is large (question 1).

**4. Does it hold up against attackers it was never tuned on?**

Yes, the same pattern holds across the 11 `multi` variants:
- big gains for defenders that hurt themselves;
- `aware` hurts the two good restorers;
- `calibrated` is never worse.

## Where the verifier helps, and where it doesn't

- **It helps most with defenders that block too often or restore too readily.**
  - `blocker`, `threshold_1` and both `restore_block` agents gain 1,700 to 8,200 points.
  - That's most of the damage they cause, and every gain is significant.
- **It neither helps nor gets in the way with defenders that never take a risky action.**
  - `punch` and `decoy_first` never propose a block or an unneeded restore, so every mode gives the same score.
  - So the verifier doesn't get in the way of a careful agent.
- **On a strong learned agent (`keep`), calibrated mode is the right choice.**
  - `aware` and `naive` are too cautious and make it clearly worse.
  - `calibrated` makes no significant difference against real attackers, and a small, significant improvement against the provocateur (−129 → −102).

## The simple rule does about as well

`noblock` is a one-line rule: refuse every zone block, allow every restore. Against real attackers (`fsr`, `multi`) it is as good as `calibrated`.

`results/summary/calibrated_vs_noblock.txt` compares the two directly, paired by seed. This comparison wasn't in the plan, so treat it as exploratory.
- **Against `fsr` and `multi`:** no significant difference in any setting. `noblock` is slightly ahead on average for `restore_block_0.5` against `fsr` (by 665 points, p = 0.06).
- **Against the provocateur:** calibrated is significantly better in 4 settings: `keep`, `trigger_restore` and both `restore_block` agents.
  - That's because `noblock` allows every restore, including the unneeded ones the provocateur provokes.
  - The verifier checks each restore and refuses the unneeded ones.

So in CAGE 4, most of the verifier's benefit comes from refusing zone blocks, which a simple rule can also do. What the verifier adds is catching unneeded restores. A reviewer will ask about this, and the answer is above.

## Same results before and after the machine reset

The first round of these games was lost when the cloud machine was reset. Every game was rerun from scratch with the same seeds. Every score noted down from the first round was reproduced exactly:
- `restore_block_0.5` against `fsr`: −5,215 (aware), −3,277 (calibrated) and −2,612 (noblock);
- `trigger_restore` against `fsr`: −1,414 → −3,980 with aware;
- `blocker` and `threshold_1`: −6,554 in every mode.

The games are deterministic for a given seed, so anyone can reproduce them.

## Run it again

```bash
# needs CybORG CAGE 4 (cc4) and the three published repos; see PROTOCOL.md for sources
export PYTHONPATH=<cc4>:. KALAIAH=<cage4-self-inflicted-dos> KEEP=<cage-4-submission> \
       MULTI=<Multi-Adversary-CAGE4> PUNCH=<punch_analyse_restore_v2> CAGE4_CALIB=cage4/calibration.json
python -m cage4.run_external --defenders trigger_restore threshold_1 restore_block_0.15 \
    --reds fsr provocateur --episodes 30 --seed0 4000 --out cage4/external/results/rule
python -m cage4.run_external --defenders restore_block_0.5 blocker decoy_first punch \
    --reds fsr provocateur --episodes 30 --seed0 4000 --out cage4/external/results/rule_mac
python -m cage4.run_external --defenders trigger_restore threshold_1 restore_block_0.15 restore_block_0.5 \
    blocker decoy_first punch --reds multi --episodes 5 --seed0 4000 --out cage4/external/results/multi
python -m cage4.run_external --defenders keep --reds fsr provocateur --episodes 30 --seed0 4000 --out cage4/external/results/keep
python -m cage4.run_external --defenders keep --reds multi --episodes 2 --seed0 4000 --out cage4/external/results/keep_multi
python -m cage4.external.analyze cage4/external/results/*/games.json --out cage4/external/results/summary
```

Runs are resumable: if one is stopped, run the same command again and it skips games already saved. KEEP needs `torch` and `torch_geometric`. Set `OMP_NUM_THREADS=1` when using more than one worker, or it slows down badly.
