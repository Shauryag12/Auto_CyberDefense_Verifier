"""MulVAL baseline: the real rule set gives MulVAL's published answer, and
on our maps it reaches the same conclusions as our own reachability code."""

import shutil
import subprocess
from pathlib import Path

import pytest

from experiment.networks import build_network
from experiment.run_experiment import candidate_actions, load_setup
from models.knowledge import KnowledgeView
from models.verification_result import Decision
from tools.build_view import build_from_dicts
from verifier.mulval_baseline import RULES, MulvalImpactStyle
from verifier.pipeline import NaiveVerifier

pytestmark = pytest.mark.skipif(shutil.which("swipl") is None, reason="needs SWI-Prolog")

THREE_HOST = """
attackerLocated(internet).
hacl(internet, webServer, tcp, 80).
hacl(webServer, _, _, _).
hacl(fileServer, _, _, _).
hacl(workStation, _, _, _).
hacl(H, H, _, _).
networkServiceInfo(fileServer, mountd, rpc, 100005, root).
nfsExportInfo(fileServer, '/export', _, workStation).
nfsExportInfo(fileServer, '/export', _, webServer).
vulExists(fileServer, vulID, mountd).
vulProperty(vulID, remoteExploit, privEscalation).
localFileProtection(fileServer, root, _, _).
vulExists(webServer, 'CAN-2002-0392', httpd).
vulProperty('CAN-2002-0392', remoteExploit, privEscalation).
networkServiceInfo(webServer, httpd, tcp, 80, apache).
nfsMounted(workStation, '/usr/local/share', fileServer, '/export', read).
"""


def test_rules_reproduce_mulvals_three_host_example(tmp_path):
    # The example from the MulVAL papers (testcases/3host): the attacker
    # gets apache on the web server and root on the file server and the
    # workstation.
    facts = tmp_path / "input.pl"
    facts.write_text(THREE_HOST)
    out = subprocess.run(
        ["swipl", "-q", "-g", f"consult('{RULES}'), consult('{facts}'), "
         "forall(execCode(H, U), format('~w ~w~n', [H, U])), halt."],
        capture_output=True, text=True, check=True).stdout.split("\n")
    assert {l for l in out if l} == {"webServer apache", "fileServer root", "workStation root"}


def test_mulval_with_impact_agrees_with_our_map_trusting_verifier(tmp_path):
    truth, obs, policy = build_network("hospital", 1, 0.5)
    env, pol, vp = load_setup(truth, build_from_dicts(truth, obs), tmp_path, policy)
    mulval = MulvalImpactStyle(env, pol, KnowledgeView.from_file(env, vp))
    naive = NaiveVerifier(env, pol, KnowledgeView.from_file(env, vp))
    for a in candidate_actions(env):
        assert (mulval.verify(a).decision == Decision.APPROVE) == \
               (naive.verify(a).decision == Decision.APPROVE)
