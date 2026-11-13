# Experiment: does the verifier hold up across many realistic networks?

A single hand-built network can be arranged to flatter the verifier. This
experiment answers the general question with real numbers: it generates
about 3,300 networks of six different kinds, gives every verifier an
incomplete map of each one, asks them all to judge the same actions, and
grades every answer against the truth.

## The six network types (`networks.py`)

| Type | Modeled on | What makes it hard |
| --- | --- | --- |
| Enterprise | the original template: web/app tiers, shared auth and DNS, rare batch jobs | the baseline from the first experiment |
| Small office | a flat small-business network with one domain controller and an accounting app | little redundancy, shared local admin passwords, thin monitoring |
| Cloud / SaaS | microservices running as replicas behind an API gateway, with a CI/CD pipeline | many dependencies; developer laptops are poorly watched |
| Hospital | an EHR system, an HL7 integration engine, imaging (PACS), medical devices | devices can't run security agents, so they're always hard to see |
| University | lab machines, a learning system, student records, single sign-on, a research cluster | many loosely managed machines outside the domain |
| Manufacturing | an office (IT) side and a plant (OT) side joined by a jump host, with controllers and operator screens | the plant floor can't be monitored from the hosts |

Each type varies by seed (pool sizes, which attack edges exist), and each
has its own monitoring maturity. Attack edges are abstract graph links with
a kind (credential, exploit, local_secret, pipeline, undocumented) that
decides which monitoring tool could notice them.

## What it does

1. **Generate** a network of one type.
2. **Monitor** it: each host is well or poorly monitored depending on the
   visibility setting, its role, and whether it can run an agent.
3. **Build the verifier's map** with the same rules as the hand-built
   scenario (`tools/build_view.py`), so blind spots come from how the tools
   see, not from hand-picking.
4. **Ask every candidate action** from the *true* network (isolate every host
   the attacker can reach, block every real attack edge from those hosts).
5. **Grade** each verifier's answer against the Oracle.

There are two sweeps, run on every network type, with 25 networks per point:

- **Realistic:** the share of well-monitored hosts drops from 100% to 40%.
- **Random map loss:** monitoring stays at 100%, but 0–50% of the map is
  deleted at random, so things go missing even on well-monitored hosts.
- **Clumped map loss:** the same amount of loss, but whole groups of
  same-type hosts lose their records at once, the way a broken log pipeline
  or a failed import loses data in practice. This one is hard for the peer
  check: when every web server loses the same records, they still look
  like each other.

## The verifiers

- **Naive** trusts the map.
- **Cautious** has the same uncertainty checks as Aware, but can't re-scan.
- **Aware v1** is the first design. Its doubt comes only from monitoring
  coverage, so it can't doubt a well-monitored host.
- **Aware (current)** adds two fixes so it can, plus a calibrated score:
  1. **Peer check.** Hosts that do the same job usually have the same
     relationships. If most of a host's peers need DNS and this one doesn't
     on the map, the map is probably missing something.
  2. **Learned miss rate.** Every re-scan of a host the map claimed to know
     well is a test of the map. If those scans keep finding surprises, trust
     the whole map less. The first five approvals each audit their target,
     so there is something to learn from.
  3. **Calibrated confidence** (`verifier/calibration.py`). The raw score is
     turned into a real probability that acting on the best guess is right,
     using a curve learned on separate training networks.

An earlier version also re-checked every high-risk approval. The ablation
showed it added nothing on top of the warm-up audits, so it was removed.

## Run it

```bash
python -m experiment.calibrate                                             # learn the curve (~1 min)
python -m experiment.run_experiment --seeds 25 --out experiment/results   # ~20 min on 2 cores
python -m experiment.plot --results experiment/results
```

The calibration curve is trained on networks with seeds 1000 and up. The
test networks use seeds 0–24, so the curve is never scored on its own
training data. It is trained only on the realistic and random-loss sweeps;
clumped loss is held back as a check on data it has never seen.

For a quick check, use `--seeds 3` or `--archetypes enterprise hospital`.

Outputs: `rows.csv` (one row per network and verifier), `summary.json`,
`calibration.json`, `ablation.json`, `results_table.txt`, and charts:
`sweep_monitoring.png`, `sweep_adversarial.png`, `sweep_clustered.png`,
`by_network_*.png`, `calibration.png`, `ablation.png`.

## Results (25 networks per point per type; all six types pooled)

About 3,300 networks in total: 2,700 in the three sweeps and 600 in the
ablation.

**Realistic sweep.** Aware stays the most accurate at every level.

| Well monitored | Naive unsafe | Cautious unsafe | Aware unsafe | Cautious needless | Aware needless | Aware accuracy | Aware re-scans/action |
| --: | --: | --: | --: | --: | --: | --: | --: |
| 100% | 2.1% | 0.1% | 0.8% | 8.0% | 2.1% | 97.1% | 0.20 |
| 70% | 4.3% | 0.0% | 1.4% | 8.6% | 2.4% | 96.3% | 0.26 |
| 40% | 4.4% | 0.0% | 0.9% | 9.3% | 2.2% | 96.9% | 0.33 |

**Random map loss.** This is where the first design fell short, and where
the fixes show up.

| Map hidden | Naive unsafe | Aware v1 unsafe | Aware unsafe | Cautious needless | Aware needless | Aware accuracy |
| --: | --: | --: | --: | --: | --: | --: |
| 10% | 3.9% | 3.1% | 1.1% | 8.0% | 2.5% | 96.4% |
| 20% | 4.1% | 3.3% | 1.4% | 8.2% | 3.5% | 95.1% |
| 40% | 2.8% | 3.3% | 1.7% | 9.0% | 6.2% | 92.0% |

**Clumped map loss.** Aware still makes clearly fewer dangerous mistakes
than v1 and Naive, but the gap to v1 is smaller than with random loss.

| Map hidden | Naive unsafe | Aware v1 unsafe | Aware unsafe | Cautious needless | Aware needless | Aware accuracy |
| --: | --: | --: | --: | --: | --: | --: |
| 10% | 3.0% | 2.5% | 1.5% | 8.5% | 4.2% | 94.2% |
| 20% | 2.9% | 2.4% | 1.6% | 8.8% | 5.1% | 93.2% |
| 40% | 1.5% | 1.3% | 0.9% | 9.4% | 7.1% | 92.0% |

In all three sweeps, Cautious approves the fewest unsafe actions
(0.0–0.4%), but it escalates 8–9% of safe actions every time. Aware keeps
both kinds of mistake low for 0.1–0.33 re-scans per action.

**By network type** (random loss, 20% hidden), Aware v1 → Aware: enterprise
6.5% → 1.0%, hospital 2.6% → 0.4%, manufacturing 3.0% → 1.0%, small office
4.4% → 3.0%. Cloud (2.5% → 2.4%) and university (about 1% for both) didn't
change. With clumped loss (20%), cloud improves the most (3.6% → 1.7%), and
manufacturing is about the same (0.6% → 0.8%).

**Ablation** (`ablation.png`). The learned miss rate does most of the work.
Removing it raises unsafe approvals from 1.4% to 2.7% at 20% random loss,
from 1.7% to 3.0% at 40%, and from 1.6% to 2.3% with clumped loss. The peer
check helps a little with random loss (1.8% → 1.4% at 20%) and not at all
with clumped loss (1.6% either way), as expected, since there the peers
lose the same records.

**Calibration** (`calibration.png`). Calibration is measured on the rounds
where the verifier's three pictures disagreed, which is the only time
confidence is used. The question is whether, when it says X% sure, its best
guess is right X% of the time.

- **The raw score is far off,** with an average error of 0.43–0.58. It ranks
  situations sensibly (a higher score means more often right), but the
  numbers themselves mean little.
- **The calibrated score is honest on average,** with an error of 0.04 on
  the realistic sweep and 0.05 on random loss. On clumped loss, which it
  never trained on, the error is 0.10.
- **It is still too confident at the top when the map has holes.** With
  random or clumped loss, rounds where it says about 85% sure were right
  only about 60% of the time.
- **Calibration did not change the decisions.** Unsafe and needless rates
  are within 0.1 point of the uncalibrated version. When the pictures
  disagree, the best guess is right only about 60% of the time, so
  escalating there is usually the right call. (An earlier write-up said the
  score was "too modest" and escalated too much. That came from counting
  escalations as correct and was wrong.)

## Compared with existing approaches (Weekly Report 3)

`verifier/baselines.py` rebuilds the decision logic of five approaches from
the related work and runs them on exactly the same networks and actions
(`python -m experiment.run_experiment --verifiers naive aware_cal voscus unity cipher morpheus`,
then `python -m experiment.plot_baselines`). None of them publish runnable
code, so these are re-creations of how each one *decides*, built on our own
map and graph code. Charts and the full table are in `results_baselines/`.

| Approach (as rebuilt) | What it checks | Unsafe % | Harmful % | Needless % |
| --- | --- | --- | --- | --- |
| Permission gate (Databricks-style) | is the agent allowed? | 81.0 | 8.12 | 0.0 |
| Blast radius + policy (Voscus-style) | what might break | 73.7 | 1.21 | 0.0 |
| Map simulation (Stream-style, = old Naive) | breaks + stops attacker, trusts map | 4.4 | 0.14 | 6.5 |
| Risk triage (CIPHER-A-style) | as above + asset risk and urgency | 3.7 | 0.14 | 6.7 |
| Evidence labels (D3 Morpheus-style) | as above + won't approve on weak evidence | 0.6 | 0.00 | 9.0 |
| **Ours** | as above + asks whether the unknowns matter, re-scans | 0.9 | 0.00 | 2.2 |

(Realistic sweep, 60% of hosts poorly monitored, all six network types.
"Harmful" is the narrower kind of unsafe: the action really breaks a
critical service or protected host, rather than just not stopping the
attacker.)

What it shows:

- **Gates that don't model the attack approve almost everything.** Most
  proposed actions don't stop the attacker, and a permission or blast-radius
  check can't tell. That is outside what those tools were built for, so the
  fairer number for them is "harmful", where Voscus-style does reasonably
  (about 1%, rising to 5% as the map loses data) and a pure permission check
  does not (8%).
- **Trusting the map is the main source of risk.** Stream-style and
  CIPHER-A-style both rely on the map being complete. CIPHER-A's risk
  weighting removes a little of the danger but not the cause, because its
  caution follows how important the asset is, not how much is known.
- **Evidence labels are the strongest existing idea, and match us on
  safety.** Morpheus-style is as safe as ours, and slightly safer at full
  monitoring (0.6% vs 0.8%). Its cost is caution: it holds back any action
  near weak evidence, whether or not that evidence could change the answer,
  and it never gathers more. It escalates 3-4x as many safe actions as ours
  on the realistic sweep, and under map loss it lets a few harmful actions
  through (up to 0.4%) where ours lets through almost none (at most 0.06%).
- **So the honest claim is**: same safety as the best existing approach,
  with far fewer needless escalations, and the best accuracy in every
  condition tested.

Caveats: CIPHER-A uses an LLM to imagine outcomes; our version uses the map
instead, which if anything flatters it. The thresholds in each re-creation
(risk cut-off, what counts as "confirmed") use the same policy settings as
our verifier and were not tuned for or against any approach.

## A real tool as a baseline: MulVAL (`verifier/mulval_baseline.py`)

The other existing approaches are re-creations. MulVAL (Ou, Govindavajhala
and Appel, USENIX Security 2005) is a widely used attack-graph tool, so we
ran it unchanged: its own rule file (`kb/interaction_rules.P` from
github.com/risksense/mulval, GPL-3.0), converted clause for clause by
`verifier/mulval/convert.pl` so SWI-Prolog can load it (XSB, MulVAL's usual
engine, wasn't installable here). On MulVAL's 3-host test case it gives the
published result (a test checks this).

Each observed attack edge u -> v becomes network access from u to a
remotely exploitable service on v, the standard MulVAL encoding. MulVAL
says what the attacker can reach; an action is approved if the target is
reachable before it and not after.

- **mulval:** MulVAL alone, as it is used for hardening.
- **mulval_impact:** MulVAL plus the service-impact check from our map.

At 60% of hosts poorly monitored (150 networks, paired with ours):

| | Unsafe % | Harmful % | Needless % |
| --- | --- | --- | --- |
| MulVAL alone | 5.58 | 1.18 | 6.54 |
| MulVAL + impact check | 4.41 | 0.14 | 6.54 |
| Map simulation (Stream style, our re-creation) | 4.41 | 0.14 | 6.54 |
| **Ours** | 0.86 | 0.00 | 2.23 |

- **MulVAL plus the impact check makes exactly the same approve/hold
  call as our map-simulation baseline on every action of all 2,700
  networks.** So that baseline is not a weak home-made stand-in: a real,
  published tool reaches the same answers from the same map.
- **MulVAL alone approves actions that break critical services** (1.2% to
  2.1% harmful approvals), because it models attack paths, not services.
- **Ours vs MulVAL + impact**, paired: needless escalations lower in every
  condition (p < 10^-8) and harmful approvals lower (p ≤ 0.03). Unsafe
  approvals are lower under poor monitoring and 20% random loss
  (p ≤ 0.001), but not significantly under clumped loss (p = 0.23).
  Full results: `results_mulval/`.

## Are the differences real? (`stats.py`)

Each comparison is paired: our verifier and the other one on the same
networks. For the average difference we give a 95% bootstrap confidence
interval (resampling whole networks) and an exact sign test, which makes
no assumption about the shape of the differences. Full table:
`results_baselines/stats_table.txt`. At 60% of hosts poorly monitored
(150 networks):

| Ours vs | Unsafe approvals (points) | Needless escalations (points) |
| --- | --- | --- |
| Map simulation (Stream style) | -3.6 [-4.9, -2.2], p < 0.001 | -4.3 [-5.7, -3.1], p < 0.001 |
| Risk triage (CIPHER-A style) | -2.8 [-4.0, -1.7], p < 0.001 | -4.5 [-5.8, -3.3], p < 0.001 |
| Evidence labels (Morpheus style) | +0.2 [-0.4, +0.9], p = 1.0 | -6.7 [-8.0, -5.6], p < 0.001 |
| Cautious (never re-scans) | +0.9 [+0.4, +1.4], p < 0.001 | -7.1 [-8.4, -5.9], p < 0.001 |

- Against map-trusting approaches (Stream and CIPHER-A style), ours is
  significantly less wasteful in every condition (p < 10^-8). It is
  significantly safer under poor monitoring and 20% random loss
  (p < 0.005), but not under heavy random loss or clumped loss, where the
  sign test can't separate them (p = 0.2 to 0.8) even though ours is ahead
  on average.
- Against Morpheus-style, safety is statistically the same everywhere
  (p from 0.2 to 1), and the reduction in needless escalations is
  significant everywhere (p < 10^-17).
- Cautious is significantly safer than ours, by about 1 point, and
  escalates 3 to 7 points more. That is the trade-off re-scanning makes.

## What if re-scans miss things? (`results_scanner/`)

Re-scans used to read the true network: instant and never wrong. Now a
re-scan finds each real relationship with probability *recall*. Anything
it misses gets a "looked and saw nothing" observation weighted by the
recall, instead of being deleted, and the host's trust after the scan is
capped at the recall. We swept recall from 1.0 to 0.5 on two maps: half
the hosts poorly monitored, and 20% of the map lost at random.

![Scanner sweep](results_scanner/scanner_sweep.png)

- **At realistic scanner quality (0.7 to 0.9) the advantage holds but
  shrinks.** Needless escalations rise from 2.5% to 5.0% (poor monitoring)
  and 3.5% to 5.6% (random loss), still below Morpheus-style (8.8% and
  7.3%). Safety stays statistically level with Morpheus-style.
- **Below 0.7 a scan can't earn enough trust**, because trust after a scan
  equals the recall and the bar is 0.7. The verifier then falls back to
  asking a human, like the cautious version: very safe (0.1% to 0.4%
  unsafe), but no fewer escalations than the others, and it wastes about
  2 re-scans per action. A sensible fix is to stop re-scanning when the
  scanner can't clear the bar.
- Scan cost is still counted, not timed. On these maps there is no clock,
  so a re-scan's delay doesn't change the outcome. CAGE is where delay is
  tested (see `cage/README.md`).

## Do the results depend on the settings? (`results_sensitivity/`)

Each hand-picked setting was moved one at a time and the main comparison
rerun (3 conditions x 6 network types x 10 networks).

| Setting | Ours unsafe % | Ours needless % | Morpheus-style unsafe % | Morpheus-style needless % |
| --- | --- | --- | --- | --- |
| Default | 1.16 | 3.55 | 1.48 | 7.75 |
| Coverage bar 0.6 / 0.8 | 1.16 / 1.01 | 3.52 / 3.39 | 1.48 | 7.75 |
| Known-edge bar 0.6 / 0.8 | 1.16 / 1.16 | 3.55 / 3.59 | 1.48 / 0.62 | 7.75 / 8.30 |
| Evidence half-life 15 / 60 days | 1.01 / 1.15 | 3.41 / 3.51 | 0.62 / 1.48 | 8.30 / 7.75 |
| Confidence bar -0.05 / +0.05 | 1.16 / 1.16 | 3.55 / 3.55 | 1.48 | 7.75 |

The ranking never changes, and our numbers move by at most 0.15 points.

**What the confidence bar does.** For the raw score (the uncalibrated
"aware" used above) the bar does nothing: when the three pictures
disagree, the raw score is below 0.3 in 94% of cases and never clears a
bar, so moving the bars by ±0.05 or even ±0.3 changes no decision. The
calibrated verifier we report is different: its score clears the low-risk
bar (0.6) in 49% of disagreements and the medium bar (0.75) in 3%. Moving
its bars by ±0.1 shifts unsafe approvals by at most 0.1 points and needless
escalations by at most 0.35, because most disagreements end up re-scanned
either way.

Why the raw score is so low: in a typical disagreement about 5 poorly
watched hosts are involved, with a median trust of 0.09, and the score
treats each as near-certain to hide something. In reality a re-scan of
such a host finds something new 48% of the time, and the best-guess
picture is right 61% of the time when the pictures disagree. We tried
scoring only the claims the pictures disagree about; decisions were
identical, because the blind spots, not the agreed-on claims, drive the
score. Calibration is what turns it into a usable number.

## Things the results show that aren't about Aware

- **When the threat itself is invisible, no verifier can confirm a fix.** In
  the university networks, the attacker moves between lab machines that
  aren't on the domain, so no monitoring tool records those links. Every
  verifier escalates 11–15% of actions that would actually have worked,
  because on the map they don't seem to stop anything. The same happens to
  a lesser degree in cloud networks. Better monitoring fixes this; better
  reasoning can't.
- **About 0.8% of errors remain even with full monitoring.** They come from
  relationships no tool in the simulation can see (undocumented access, and
  monthly jobs on hosts with short logs).

## What this is and isn't

- The networks are generated from six hand-designed templates based on how
  those organisations are typically built. They are not copies of real
  networks.
- Re-scans are simulated from the true network. Their accuracy is now
  varied (scanner sweep), but their delay is not modelled on these maps.
- The clumped-loss sweep groups loss by host type. Real outages can also
  follow other lines (a subnet, a monitoring vendor, a time window), which
  aren't tested yet.
