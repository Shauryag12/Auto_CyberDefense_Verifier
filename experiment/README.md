# Experiment: does the verifier hold up across many realistic networks?

A single hand-built network can be arranged to flatter the verifier. This
experiment answers the general question with real numbers: it generates
about 2,400 networks of six different kinds, gives every verifier an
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
- **Adversarial:** monitoring stays at 100%, but 0–50% of the map is deleted
  at random, so things go missing even on well-monitored hosts.

## The four verifiers

- **Naive** trusts the map.
- **Cautious** has the same uncertainty checks as Aware, but can't re-scan.
- **Aware v1** is the first design. Its doubt comes only from monitoring
  coverage, so it can't doubt a well-monitored host.
- **Aware (current)** adds three fixes so it can:
  1. **Peer check.** Hosts that do the same job usually have the same
     relationships. If most of a host's peers need DNS and this one doesn't
     on the map, the map is probably missing something.
  2. **Learned miss rate.** Every re-scan of a host the map claimed to know
     well is a test of the map. If those scans keep finding surprises, trust
     the whole map less. The first five approvals each spot-check their
     target, so there is something to learn from.
  3. **Spot check.** Before approving a high-risk action, take one fresh
     look at the host it acts on.

## Run it

```bash
python -m experiment.run_experiment --seeds 25 --out experiment/results   # ~10 min on 2 cores
python -m experiment.plot --results experiment/results
```

For a quick check, use `--seeds 3` or `--archetypes enterprise hospital`.

Outputs: `rows.csv` (one row per network and verifier), `summary.json`,
`calibration.json`, `ablation.json`, `results_table.txt`, and charts:
`sweep_monitoring.png`, `sweep_adversarial.png`, `by_network_*.png`,
`calibration.png`, `ablation.png`.

## Results (25 networks per point per type; all six types pooled)

**Realistic sweep.** Aware stays the most accurate at every level.

| Well monitored | Naive unsafe | Cautious unsafe | Aware unsafe | Cautious needless | Aware needless | Aware accuracy | Aware re-scans/action |
| --: | --: | --: | --: | --: | --: | --: | --: |
| 100% | 2.1% | 0.1% | 0.8% | 8.0% | 2.1% | 97.1% | 0.21 |
| 70% | 4.3% | 0.0% | 1.3% | 8.6% | 2.4% | 96.3% | 0.26 |
| 40% | 4.4% | 0.0% | 0.8% | 9.3% | 2.2% | 97.0% | 0.34 |

**Adversarial sweep.** This is where the first design fell short, and where
the fixes show up.

| Map hidden | Naive unsafe | Aware v1 unsafe | Aware unsafe | Cautious needless | Aware needless | Aware accuracy |
| --: | --: | --: | --: | --: | --: | --: |
| 10% | 3.9% | 3.1% | 1.1% | 8.0% | 2.5% | 96.4% |
| 20% | 4.1% | 3.3% | 1.4% | 8.2% | 3.4% | 95.2% |
| 40% | 2.8% | 3.3% | 1.7% | 9.0% | 6.1% | 92.2% |

The current design roughly halves v1's unsafe approvals when the map has
holes on well-monitored hosts. It also cuts needless escalations to well
below Cautious, for about 0.15–0.2 re-scans per action. Cautious is still
the safest on unsafe approvals (0.1–0.4%), but it escalates 8–9% of safe
actions in every condition.

**By network type** (adversarial, 20% hidden), Aware v1 → Aware: enterprise
6.5% → 1.0%, hospital 2.6% → 0.4%, manufacturing 3.0% → 1.0%, small office
4.4% → 3.0%. There was no change for cloud (2.5% → 2.4%) or university
(about 1% for both).

**Ablation** (`ablation.png`). The peer check and the learned miss rate do
the work. Removing either one raises unsafe approvals at 20% hidden from
1.4% to 1.8%. At 40% hidden, removing the learned miss rate raises it from
1.7% to 2.2%, while removing the peer check makes no clear difference (1.5%). The separate high-risk spot check added nothing
measurable on top of the warm-up audits, because they already scan the
same hosts. It can be dropped or redesigned.

**Calibration** (`calibration.png`). This is measured only on decisions
where confidence actually decided the outcome. The score is strongly
*under*confident: decisions made at confidence below 0.5 were right 79–100%
of the time, giving an expected calibration error of about 0.73. The verifier
is more careful than it needs to be, so a calibrated score could approve
more safe actions without adding risk. That's the next step.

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
- Re-scans are simulated: instant and always correct. The re-scan counts
  are a lower bound on real-world cost.
- The adversarial sweep deletes relationships at random. Real data loss is
  usually clustered (one broken log pipeline, one failed import), which may
  be easier or harder to detect.
