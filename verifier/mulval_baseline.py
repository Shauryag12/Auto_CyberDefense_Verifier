"""MulVAL as a baseline: a real attack-graph tool, run unchanged.

MulVAL (Ou, Govindavajhala and Appel, USENIX Security 2005) derives what
an attacker can reach from facts about the network, using a fixed set of
Prolog "interaction rules". We run its own rule file
(kb/interaction_rules.P from github.com/risksense/mulval), converted
clause for clause by verifier/mulval/convert.pl so SWI-Prolog can load it
(XSB, MulVAL's usual engine, wasn't installable here). On MulVAL's own
3-host test case it gives the published result.

What MulVAL is given: the verifier's observed map, exactly as the other
map-trusting verifiers see it. Each observed attack edge u -> v becomes
network access from u to a service on v that has a remote,
privilege-escalating vulnerability: the standard MulVAL encoding of "the
attacker can move from u to v". The attacker starts on its usual host.

How it decides (MulVAL itself only says what is reachable):

  mulval         reachability only, as MulVAL is used for hardening:
                 approve an action if the target is reachable before it
                 and unreachable after it; protected hosts still apply
  mulval_impact  the same, plus the service-impact check from our map
                 (escalate if a critical service would break), which makes
                 it a full map-trusting verifier with MulVAL as its engine

Needs `swipl` (SWI-Prolog) on the PATH. All questions for one network are
answered in a single Prolog run.
"""

import os
import subprocess
import tempfile
from pathlib import Path

from models.verification_result import Decision
from verifier.graph_verifier import get_broken_services, get_critical_services, get_disabled_services
from verifier.simulator import simulate_action

RULES = Path(__file__).parent / "mulval" / "rules.pl"

DRIVER = r"""
:- initialization(main, main).
cut(isolate(H)) :- retractall(hacl(H, _, _, _)), retractall(hacl(_, H, _, _)).
cut(block(U, V)) :- retractall(hacl(U, V, _, _)).
reaches(Goal) :- abolish_all_tables, ( call(execCode(Goal, _)) -> true ; fail ).
main :-
    goal(G),
    ( reaches(G) -> format("before yes~n") ; format("before no~n") ),
    forall(question(I, A),
           ( findall(hacl(X, Y, P, Q), hacl(X, Y, P, Q), Saved),
             cut(A),
             ( reaches(G) -> R = yes ; R = no ),
             retractall(hacl(_, _, _, _)),
             forall(member(F, Saved), assertz(F)),
             format("~w ~w~n", [I, R]) )).
"""


def _atom(name):
    return "'" + str(name).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _key(action):
    if action.action_type == "ISOLATE_HOST":
        return ("isolate", action.target)
    return ("block", action.source, action.target)


class _MulvalOracle:
    """Answers "can the attacker reach the target after this action?" for
    one observed map, all at once."""

    def __init__(self, environment, view):
        self.env = environment
        self.view = view
        self.answers = None

    def _questions(self):
        hosts = [h["id"] for h in self.env.hosts]
        edges = {(e["from"], e["to"]) for e in self.env.attack_edges}
        edges |= set(self.view.attack_graph().edges())
        return [("isolate", h) for h in hosts] + [("block", u, v) for u, v in sorted(edges)]

    def _facts(self, questions):
        g = self.view.attack_graph()   # every observed relationship, as the other map-trusting verifiers use
        lines = [f"attackerLocated({_atom(self.env.attacker_start)}).",
                 f"goal({_atom(self.env.attack_target)})."]
        ports = {}
        for u, v in g.edges():
            port = ports.setdefault(v, 1000 + len(ports))
            lines.append(f"hacl({_atom(u)}, {_atom(v)}, tcp, {port}).")
        for v, port in ports.items():
            lines += [f"vulExists({_atom(v)}, {_atom('cve_' + v)}, {_atom('svc_' + v)}).",
                      f"vulProperty({_atom('cve_' + v)}, remoteExploit, privEscalation).",
                      f"networkServiceInfo({_atom(v)}, {_atom('svc_' + v)}, tcp, {port}, root)."]
        for i, q in enumerate(questions):
            term = (f"isolate({_atom(q[1])})" if q[0] == "isolate"
                    else f"block({_atom(q[1])}, {_atom(q[2])})")
            lines.append(f"question({i}, {term}).")
        return "\n".join(lines) + "\n"

    def _run(self):
        questions = self._questions()
        with tempfile.TemporaryDirectory() as d:
            facts, driver = Path(d, "facts.pl"), Path(d, "driver.pl")
            facts.write_text(self._facts(questions))
            driver.write_text(DRIVER)
            out = subprocess.run(
                ["swipl", "-q", "-g", f"consult('{RULES}'), consult('{facts}')", str(driver)],
                capture_output=True, text=True, timeout=600, env={**os.environ, "LANG": "C"})
        if out.returncode != 0:
            raise RuntimeError(f"MulVAL run failed: {out.stderr[-500:]}")
        lines = out.stdout.split()
        before = lines[1] == "yes"
        after = {questions[int(i)]: r == "yes" for i, r in zip(lines[2::2], lines[3::2])}
        self.answers = (before, after)

    def reachable(self, action):
        if self.answers is None:
            self._run()
        before, after = self.answers
        return before, after[_key(action)]


class _Verdict:
    def __init__(self, decision, reasons):
        self.decision = decision
        self.reasons = reasons


class MulvalStyle:
    with_impact = False

    def __init__(self, environment, policy, view):
        self.policy = policy
        self.view = view
        self.oracle = _MulvalOracle(environment, view)

    def verify(self, action):
        deps = self.view.dependency_graph()
        after = simulate_action(deps, action)
        disabled = get_disabled_services(deps, after)
        violations = self.policy.check(action, disabled)
        if violations:
            return _Verdict(Decision.REJECT, violations)
        before, still = self.oracle.reachable(action)
        if not before:
            return _Verdict(Decision.REJECT, ["MulVAL: target not reachable on the map"])
        if still:
            return _Verdict(Decision.REJECT, ["MulVAL: target still reachable after the action"])
        if self.with_impact:
            affected = sorted(set(disabled) | set(get_broken_services(deps, after)))
            critical = get_critical_services(deps, affected)
            if len(critical) > self.policy.max_critical_services_affected:
                return _Verdict(Decision.ESCALATE, [f"would break {', '.join(critical)}"])
        return _Verdict(Decision.APPROVE, ["MulVAL: action cuts every derivation of the goal"])


class MulvalImpactStyle(MulvalStyle):
    with_impact = True
