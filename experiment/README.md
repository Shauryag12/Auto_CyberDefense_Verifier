# Experiment: does the verifier hold up across many networks?

A single hand-built network can be arranged to flatter the verifier. This
experiment answers the general question with real numbers, by generating
hundreds of random networks and measuring every verifier on all of them.

## What it does

1. **Generate** random enterprise-shaped networks (`generate.py`): redundant
   web and app tiers, shared auth/DNS, business services, rare weekly/monthly
   batch jobs, and a mix of attack-edge kinds. Size and shape vary by seed.
2. **Build the verifier's map** from simulated monitoring tools
   (`tools/build_view.py`), so blind spots come from how the tools see, not
   from hand-picking.
3. **Ask every candidate action** derived from the *true* network (every host
   the attacker can reach, every real attack edge from a reachable host), so
   the action set is identical whatever the verifier can see. Grade each
   verdict against the Oracle (which sees the true network).
4. **Sweep two things** and average over 50 networks per point:
   - **Monitoring** (realistic): visibility 1.0 -> 0.4. Fewer hosts well
     monitored, so blind spots land on poorly-monitored hosts. This is the
     case the verifier is designed for.
   - **Adversarial** (hard): at full monitoring, drop a fraction of observed
     relationships at random, so things go missing on well-monitored hosts
     too. This is the case the verifier is **not** designed for.

## Run it

```bash
python -m experiment.run_experiment --seeds 50 --out experiment/results
python -m experiment.plot --results experiment/results
```

Outputs: `rows.csv` (per-network), `summary.json`, `results_table.txt`, and
two charts (`sweep_monitoring.png`, `sweep_adversarial.png`). 650 networks
take about 2-3 minutes.

## Headline results (50 networks per point, +/- std across networks)

**Realistic sweep (the verifier's strong case).** As monitoring drops from
100% to 40% of hosts:

| Visibility | Naive unsafe | Aware unsafe | Cautious needless | Aware needless | Aware accuracy |
|-----------:|-------------:|-------------:|------------------:|---------------:|---------------:|
| 100% | 1.7% | 1.7% | 1.8% | 0.0% | 98.3% |
| 70%  | 6.3% | 3.0% | 4.1% | 0.0% | 97.0% |
| 40%  | 10.2% | 1.8% | 5.3% | 0.6% | 97.5% |

As the map gets worse, naive's unsafe approvals climb to ~10%, while aware
stays near 2% and keeps the highest accuracy (~97-98%) at every level. Aware
also avoids the needless escalations that cautious racks up (up to ~5%). It
pays for this with a modest number of re-scans (about 0.2 per action at low
visibility).

**Adversarial sweep (the honest limitation).** When relationships are hidden
on well-monitored hosts, the confidence score can't tell, because it keys off
coverage. Aware still beats naive on unsafe approvals, but it no longer beats
cautious: cautious becomes the safest because it escalates more. At 20-40%
hidden, aware's unsafe rate (~5.5%) sits between naive (~6-9%) and cautious
(~3%). This is the case the next design iteration (a confidence score that
doesn't rely only on coverage, and calibration) needs to fix.

## What this is and isn't

- It's real: 650 networks, ~1,500 actions per sweep point, run through the
  shipping verifier code, graded against ground truth.
- Re-scans are still simulated (instant and perfect), so the re-scan counts
  are a lower bound on real-world cost.
- The generator makes one family of networks. Different topologies could
  shift the numbers.
