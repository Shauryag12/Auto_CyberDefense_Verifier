# auto_cyber_d_verifier

An **uncertainty-aware verification layer** for autonomous cyber defense.

An autonomous security agent proposes a response (isolate a host, block a
connection). Before anything executes, this layer checks:

1. **Security effect.** Does the action actually cut the attacker off? It counts attack paths before and after.
2. **Operational impact.** Which legitimate services break, including indirect, multi-hop dependencies?
3. **Policy.** Does the action touch protected assets?
4. **Uncertainty.** How much should we trust the answer, given that our map of the network is incomplete and partly stale?

The fourth question is the research focus. Most pre-execution verifiers
assume their dependency map is complete. Real maps are not: dependencies go
undocumented and observations age. A verifier that trusts an incomplete map
will confidently approve actions that break things.

## How the uncertainty-aware verifier works

For each proposed action it evaluates three **impact tiers**:

| Tier | Assumes |
|---|---|
| **Known** | Only dependencies we're confident about (effective confidence ≥ threshold) |
| **Possible** | Every dependency we've ever observed, however stale |
| **Worst case** | Poorly monitored hosts in the blast radius also have a critical dependent we've never seen |

Edge confidence decays with age (a configurable half-life), and each host
carries a monitoring-coverage score.

- **All tiers agree:** uncertainty doesn't change the answer, so the verifier returns it.
- **Tiers disagree:** it computes a **verification confidence** score (worst host coverage in the impact region × certainty of the edges touching it).
  - **High confidence:** it trusts the observed map.
  - **Low confidence:** the verdict is **UNCERTAIN**. The verifier gathers evidence by re-scanning the least-certain host, updates its map and re-evaluates.
  - **Evidence budget exhausted:** a human decides (**ESCALATE**).

## Example result

`data/environment.json` is the ground truth. `data/verifier_view.json` is what
monitoring has observed: it is missing an undocumented `payroll_export -> employee_pc`
dependency and has poor coverage of two hosts.

```
Action                          Oracle    Naive             Cautious            Aware (ours)
ISOLATE_HOST employee_pc        ESCALATE  APPROVE (UNSAFE)  ESCALATE (ok)       ESCALATE (ok)
ISOLATE_HOST jump_box           APPROVE   APPROVE (ok)      ESCALATE (needless) APPROVE (ok)
...
                                          Naive   Cautious   Aware (ours)
Unsafe approvals                          1       0          0
Needless escalations                      0       1          0
```

- **Oracle:** full ground truth. It shows what really happens.
- **Naive:** trusts the partial map as if it were complete. It approves isolating `employee_pc` and silently breaks payroll.
- **Cautious:** has the uncertainty tiers but never gathers evidence. It is safe but escalates everything it can't see clearly.
- **Aware:** re-scans only when uncertainty would change the decision. It is both safe and not over-cautious.

## Run it

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python main.py             # reasoning trace + comparison table
python main.py --verbose   # also full oracle report per action
python -m pytest           # 49 tests
```

## Project layout

```
data/
  environment.json      ground truth network (hosts, dependencies, attack paths)
  verifier_view.json    partial, stale observed view the verifier works from
  policies.json         protected hosts, thresholds, evidence budget
  test_cases.json       candidate actions + expected decision per verifier
models/
  environment.py        loads + validates ground truth
  knowledge.py          KnowledgeView: confidence decay, tier graphs, probe()
  action.py             ISOLATE_HOST, BLOCK_CONNECTION
  verification_result.py
graphs/                 build dependency + attack graphs (NetworkX)
verifier/
  simulator.py          apply an action to a copy of a graph
  graph_verifier.py     reachability-based impact + attack-path metrics
  policy_engine.py      hard rules
  decision_engine.py    APPROVE / ESCALATE / REJECT
  pipeline.py           deterministic Verifier (oracle + naive baseline)
  uncertainity.py       UncertaintyAwareVerifier (the contribution)
tests/
```

## Current assumptions / limitations

- The host inventory is complete; only dependencies are uncertain.
- The attack graph is treated as fully known.
- Re-scans are simulated by reading ground truth for one host.
- `all_simple_paths` is exponential, which is fine for lab-sized graphs.

## Roadmap

- [x] Deterministic verifier: indirect impact, attack-path metrics, policy, decisions
- [x] Uncertainty-aware verifier: impact tiers, confidence, evidence gathering
- [ ] Experiment: sweep map completeness 100% → 50% on generated networks; compare unsafe approvals and needless escalations
- [ ] Post-execution feedback: compare predicted vs. actual impact and update the map
- [ ] Uncertain attack edges; LLM agent proposing actions
