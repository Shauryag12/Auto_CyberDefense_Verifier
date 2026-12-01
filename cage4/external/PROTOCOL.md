# Test plan: the verifier on other people's agents and attackers

Written on 2026-12-01, **before any of these runs**. The verifier code is
frozen at commit `f9dcf28` (`cage4/verifier_cage4.py`, `cage4/calibration.json`).
It is not changed for this study. If a bug turns up, we report results both
before and after the fix.

## Why

So far the verifier was tested mostly on agents we wrote ourselves: the faulty
and jumpy agents. This study uses only defenders and attackers that other
people built and published, run unchanged.

## Defenders (none of them ours)

| Name | Source | What it is |
| --- | --- | --- |
| `keep` | Cybermonic, CAGE 4 5th place (github.com/cybermonic/cage-4-submission) | graph neural network trained with PPO, published weights |
| `punch` | PUNCH, 4th place | Analyse-then-Restore rule agent |
| `ppo` | PUNCH | trained PPO agent |
| `trigger_restore` | Kalaiah, "When the Cure Is the Disease" (github.com/umashankarak/cage4-self-inflicted-dos) | restores any alerted host |
| `threshold_1` | same | blocks a host's zone after 1 alert |
| `restore_block_0.15` | same | on an alert: block with p=0.15, else restore |
| `restore_block_0.5` | same | on an alert: block with p=0.5, else restore |
| `blocker` | same | `blocker(1.0)`: blocks on every alert |
| `decoy_first` | same | deploys decoys, then monitors (control: almost no gated actions) |

Kalaiah's parameter settings are the ones in his paper's defender census.

## Attackers (none of them ours)

| Name | Source |
| --- | --- |
| `fsr` | CAGE 4's own `FiniteStateRedAgent` |
| `provocateur` | Kalaiah: scans noisily, never compromises anything. Built to bait reactive defenders into breaking their own network. |
| `multi` | Kazemi Najafabadi (github.com/ArmitaKazemiNajafabadi/Multi-Adversary-CAGE4): 11 attacker variants (target A/B, operational or restricted zones, impacter, degrader, switcher, failure tracker, combined). None of the defenders were trained against them. |

## Settings

- Verifier modes: `none`, `naive`, `aware` (ours), `calibrated` (ours, threshold 0.3), `oracle`, and
  `noblock` (added after a 1-game smoke test, before any real run: refuse every zone block and allow every
  restore). A reviewer will ask whether that one-line rule does as well as the verifier.
- Seeds 4000+, never used before:
  - `fsr` and `provocateur`: 30 games per setting;
  - `multi`: 5 games per variant, so 55 games;
  - slow agents (`ppo`, and `keep` against `multi`): fewer games, stated in the results.
- 500 steps per game.

## Measures

- CAGE 4 score (higher is better).
- Kalaiah's reward breakdown, using his code unchanged:
  - `C_sec`: damage the attacker caused;
  - `C_col`: damage the defender did to its own users;
  - `C_op`: the cost of restores.
- Restores and blocks run, and how many were unneeded (checked against the true state).

## Questions, with the test fixed in advance

For each defender × attacker, every verifier mode is compared with `none`,
paired by seed:

- the mean difference;
- a 95% bootstrap confidence interval (10,000 resamples);
- a Wilcoxon signed-rank p-value, with Holm correction across all comparisons for that mode.

1. **Does the verifier ever make a defender worse?** Count the settings where `aware` is significantly below `none`.
2. **Does it stop self-inflicted damage?** Compare `C_col` under `aware` and `none`, especially against the provocateur.
3. **Does it let more attacker damage through?** Compare `C_sec` under `aware` and `none`.
4. **Does it hold up against attackers it was never tuned on?** Answer 1–3 for `multi`.

Everything is reported, including results that go against the verifier.
