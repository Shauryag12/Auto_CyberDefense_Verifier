# auto_cyber_d_verifier

An **uncertainty-aware verification layer** for autonomous cyber defense.

An autonomous security agent proposes a response: isolate a host, block a
connection. Before anything touches the network, this layer decides whether
the action is **effective** (does it actually stop the attacker?), **safe**
(what legitimate services break?) and **allowed** (does it break a hard
rule?). It does all of this while being honest about something every
existing system ignores: **its own map of the network is incomplete, stale
and sometimes contradictory.**

## Why this exists

Existing systems each solve part of the problem:

| System | What we borrow | What it assumes |
|---|---|---|
| CIPHER-A | Counterfactual "what if" before acting | An LLM can predict consequences from a small slice of the graph |
| Stream Security | Simulation against a live model; checking afterwards | The live model is accurate |
| Voscus | Deterministic, policy-as-code, no LLM in the decision | Its blast-radius map is complete |
| Databricks Unity Gateway | A mandatory gateway between agent and tools | Being *permitted* to act is the same as being *safe* to act |
| D3 Morpheus | Grading evidence as CONFIRMED / INFERRED / GAP | Used for investigation, not for approving actions |
| Dai et al. 2026 (safe remediation) | Waiting for evidence when uncertain | IT ops, not security; the uncertainty is in its predictor, not its map |

None of them ask the question this project is built around: **does what I
don't know about the network change the answer for this action?**

## How it works

```
Agent proposes action
        │
        ▼
┌─ Runtime gateway ─────────────────────────── (verifier/gateway.py)
│   the only way an action reaches the network
│        │
│        ▼
│   Knowledge model: claims + evidence ────── (models/knowledge.py)
│     every relationship has sources, age, confidence;
│     conflicts and blind spots (GAPs) are tracked explicitly
│        │
│        ▼
│   Uncertainty-aware verifier ───────────── (verifier/uncertainity.py)
│     evaluates the action on 3 maps:
│       KNOWN      only strong, fresh evidence
│       POSSIBLE   everything ever reported
│       WORST      + blind spots may hide critical dependents / attack routes
│     each evaluated by the deterministic verifier (verifier/pipeline.py):
│       security effect (paths, independent routes)  ─ graph_verifier.py
│       service impact (with redundancy)             ─ dependency_graph.py
│       hard rules                                   ─ policy_engine.py
│        │
│        ├─ tiers agree ────────────────► decide (unknowns don't matter)
│        ├─ disagree, confidence ≥ what this risk level needs ► decide
│        ├─ disagree, confidence too low ► re-scan the most uncertain host, repeat
│        └─ evidence budget spent ──────► ESCALATE to a human
│        │
│        ▼ (if APPROVED)
│   Execute ──► observe ──► compare with prediction ── (verifier/post_execution.py)
│        │           unexpected critical outage? ► ROLL BACK
│        ▼
│   Repair the map from the discrepancy (targeted re-scans)
└──────────────────────────────────────────────────────────
```

## Results

Two scenarios live in `data/scenarios/`.

### Enterprise: a 40-host production-style network

A fictional online retailer with a redundant web tier behind two load
balancers, microservices behind an API gateway, Active Directory, redundant
DNS, SSO, a secrets vault, CI/CD, an old ERP system, backups, month-end
payroll, and staff workstations.

**Nobody hand-picks the blind spots.** `tools/build_view.py` builds the
verifier's map by applying the known limitations of each monitoring tool to
the real network:
- Flow logs miss jobs that run less often than the log history.
- APM sees load-balancer pools; raw flows don't.
- The CMDB is stale and still lists retired integrations.
- Identity graphs only see AD-joined hosts.
- Only an endpoint agent sees secrets stored on disk.

Out of that come 4 hidden attack routes, 1 undocumented dependency,
2 stale false dependencies and a documented-but-unseen monthly job.

**Nobody hand-picks the test actions either.** For each of 6 attacker
footholds, the actions an agent would plausibly propose are generated from
what it can *see*: isolate the foothold, or block or isolate each observed
next hop. That comes to 54 actions in total.

|                        | Naive | Cautious | Aware (ours) |
|------------------------|:-----:|:--------:|:------------:|
| Correct decisions (54) | 50    | 51       | **54**       |
| Unsafe approvals       | 3     | 0        | **0**        |
| Needless escalations   | 1     | 3        | **0**        |
| Targeted re-scans used | 0     | 0        | 22           |

In a full incident (phished finance workstation, 4 proposed actions), the
naive verifier approves isolating the workstation and breaks month-end
payroll, which forces a rollback. The aware verifier finds the payroll
dependency *and* an undocumented ERP-to-database route with 3 re-scans
before acting.

### Demo: 10 hosts, hand-built

Useful for explaining the idea step by step (`--scenario demo`). Naive
makes 2 unsafe approvals, cautious makes 1 needless escalation, and ours
makes 0 of each.

### What these results do and don't show

In the enterprise scenario, blind spots and poorly monitored hosts line up,
because both come from the same monitoring profile. That's realistic, but
it's also the case this verifier is designed for. The harder case is a
relationship hidden on a host we *believe* is well monitored. The
experiment (`experiment/README.md`) tests exactly that, on six kinds of
network, and the current design includes three fixes for it.

### Other people's agents and attackers (CAGE 4)

`cage4/external/` runs the verifier, unchanged, on CAGE 4 defenders that other teams published:
- Cybermonic's trained graph neural network (5th place);
- PUNCH's rule agent (4th place);
- six agents from Kalaiah's study of self-inflicted damage.

They play against CAGE 4's own attacker, Kalaiah's provocateur, and 11 attacker variants from the Multi-Adversary-CAGE4 project. That's 5,322 games, with the test plan written before any game ran.

- **Calibrated mode is never significantly worse** than running without the verifier, in any of the 24 defender × attacker settings. It is significantly better in 14.
- **Defenders that block or restore too readily gain a lot:** 1,700 to 8,200 points. Self-inflicted damage drops close to zero.
- **Aware mode is too cautious for good restorers.** It makes Cybermonic's agent and `trigger_restore` significantly worse (for example −199 → −1,250).
- **A one-line "never block a zone" rule does as well as the verifier against real attackers.** The verifier only does better when the attacker provokes unneeded restores.

Details: `cage4/external/README.md`.

### Real Linux machines (lab)

`lab/` puts the verifier's impact check between stock fail2ban and the firewall, on real Ubuntu machines with OpenSSH, real SSH users, a NAT gateway and THC-Hydra. 80 runs:

- **Outside attacker:** the verifier approves the ban, and the attacker is stopped.
- **Backup job with an old password:** stock fail2ban locks alice out of her own workstation. The verifier refuses that ban.
- **Attacker behind an address that staff also use:** the verifier refuses the ban and escalates. With no analyst present, the attacker then gets in as often as with no defence (2 of 5 runs). Even banning only the attacker's address would lock out the staff behind it.

Details: `lab/README.md`.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python main.py                       # enterprise scenario, both parts
python main.py --scenario demo       # the small explainer network
python main.py --part a --all        # every generated action, not just disagreements
python main.py --verbose             # reasoning trace for each shown action
python tools/build_view.py data/scenarios/enterprise   # rebuild the map from the monitoring rules
python -m pytest                     # 147 tests
python -m experiment.calibrate       # learn the confidence calibration curve
python -m experiment.run_experiment  # the full experiment (see experiment/README.md)
python -m experiment.plot            # charts + results table
```

## Layout

```
data/calibration.json   learned confidence calibration curve (experiment/calibrate.py)
data/scenarios/<name>/
  environment.json       ground truth (never shown to the verifier)
  observability.json     (enterprise) which monitoring covers which host
  verifier_view.json     observed map: claims, sources, ages, coverage
  policies.json          hard rules, risk levels, evidence budgets, rollback
  test_cases.json        (demo) hand-written actions + expected verdicts
  footholds.json         (enterprise) footholds to generate actions from
  incident_timeline.json Part B action sequence
tools/
  build_view.py          simulates monitoring tools to build the observed map
models/
  environment.py         ground truth + needs / needs_one_of requirements
  knowledge.py           claims, evidence fusion, conflicts, GAPs, re-scans
  action.py, verification_result.py
graphs/
  dependency_graph.py    ServiceGraph: availability with redundancy
  attack_graph.py
verifier/
  simulator.py           counterfactual copy + apply action
  graph_verifier.py      impact, attack paths, independent routes
  policy_engine.py       rules and thresholds
  decision_engine.py     APPROVE / ESCALATE / REJECT
  pipeline.py            deterministic verifier; oracle + naive baselines
  uncertainity.py        uncertainty-aware verifier (the contribution)
  calibration.py         turns the raw confidence score into a real probability
  executor.py            carries actions out (simulated; Docker lab later)
  post_execution.py      prediction vs reality, learning
  gateway.py             runtime interceptor + audit log
experiment/
  networks.py            six realistic network types (enterprise, small office, cloud,
                         hospital, university, manufacturing)
  calibrate.py           learns the confidence calibration curve
  run_experiment.py      sweeps, ablation, calibration
  plot.py                charts + results table
cage4/                   the verifier on CybORG CAGE Challenge 4 (separate env, see cage4/README.md)
  external/              on other teams' published agents and attackers (cage4/external/README.md)
lab/                     real Linux machines: fail2ban, OpenSSH, Hydra, the verifier as a gate (lab/README.md)
cage/                    the verifier on CybORG CAGE Challenge 2, checking a real
                         trained agent's actions (separate Python env, see cage/README.md)
tests/                   147 tests
```

### Compared with existing approaches

Re-creations of Databricks-, Voscus-, Stream-, CIPHER-A- and D3 Morpheus-style
verification, run on the same networks: ours matches the safest one (the
Morpheus-style evidence gate) on unsafe approvals while escalating 3-4x fewer
safe actions, and has the best accuracy in every condition. Details in
`experiment/README.md`.

## Honest limitations

- Re-scans are simulated from the truth. How often they miss things is now varied (scanner sweep); their delay is only modelled in CAGE.
- The raw confidence score is far too pessimistic: it only becomes usable after calibration, and even then the confidence bar changes few decisions, because most disagreements are re-scanned anyway (see experiment/README.md).
- The host inventory is complete. Unknown *hosts*, as opposed to unknown relationships, aren't modelled yet.
- The calibrated confidence is honest on average, but still too confident at the top end when the map has holes (see experiment/README.md).
- The experiment's networks are generated from six hand-designed templates, not taken from real organisations.

- In CAGE 4, most of the verifier's gain over no verifier can also be had from a simple "never block a zone" rule. The verifier only does better when restores are provoked by an attacker (cage4/external/README.md).
- Aware mode makes good restoring agents worse; calibrated mode is needed for them.
- In the lab, refusing a ban on a shared address relies on a human answering the escalation. Without one, the attacker carries on.
- PUNCH's trained PPO agent was not run in the external study (its files were lost in a machine reset).

## Roadmap

- [x] Deterministic verifier: impact, attack paths, policy
- [x] Uncertainty tiers, confidence, targeted evidence gathering
- [x] Redundancy, evidence sources, conflicts, CONFIRMED / INFERRED / GAP
- [x] Uncertain attack edges, risk-adaptive thresholds
- [x] Gateway, execution, post-execution verification, rollback, map repair
- [x] Production-style scenario with a monitoring-simulated map and generated actions
- [x] Experiment: six network types, ~2,000 generated networks, blind spots on well-monitored hosts, ablation, calibration, charts
- [x] Confidence that can doubt a well-monitored host: peer check, learned miss rate, spot checks
- [x] Calibrate the confidence score (isotonic, trained on separate networks)
- [x] Clumped map loss (whole groups of similar hosts losing records)
- [x] Public simulator: CybORG CAGE Challenge 2 with the winning trained agent (cage/)
- [x] CAGE: agent reproduces its published score on the leaderboard-era simulator; stricter urgency rule
- [x] Imperfect re-scans, significance tests, sensitivity analysis (experiment/README.md)
- [x] MulVAL, a real attack-graph tool, as a baseline (needs SWI-Prolog)
- [x] CAGE Challenge 4: PUNCH's 4th-place agent, gating Restores and zone blocks (cage4/)
- [x] CAGE 4 stress tests: fault-rate sweep, a "jumpy" agent (found and fixed a re-scan bug), PUNCH's trained PPO agent (verifier hurts it: see cage4/README.md)
- [x] CAGE 4: tuned-then-held-out test of a calibrated Restore rule (no longer hurts PPO, but doesn't help it; worse than ours on rule-based agents; see cage4/README.md)
- [x] CAGE 4: other teams' published agents and attackers, 30 games per setting, test plan fixed in advance (cage4/external/)
- [x] Real Linux lab: fail2ban, OpenSSH, Hydra, NAT gateway, the verifier as a gate (lab/)
- [ ] Lab: auto-built map from real traffic, the full verifier instead of one rule, a human answering escalations
- [ ] Port-level actions, MulVAL-style attack-graph import
