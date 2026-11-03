"""The existing-approach baselines decide the way the report describes."""

from experiment.networks import build_network
from experiment.run_experiment import candidate_actions, load_setup
from models.knowledge import KnowledgeView
from models.verification_result import Decision
from tools.build_view import build_from_dicts
from verifier.baselines import CipherAStyle, MorpheusStyle, UnityGatewayStyle, VoscusStyle
from verifier.pipeline import NaiveVerifier


def _setup(tmp_path, visibility=1.0):
    truth, obs, policy = build_network("small_office", 3, visibility)
    env, pol, vp = load_setup(truth, build_from_dicts(truth, obs), tmp_path, policy)
    return env, pol, KnowledgeView.from_file(env, vp)


def test_permission_gate_allows_any_permitted_firewall_rule(tmp_path):
    env, pol, view = _setup(tmp_path)
    gate = UnityGatewayStyle(env, pol, view)
    for a in candidate_actions(env):
        if a.action_type == "BLOCK_CONNECTION" and not pol.check(a, []):
            assert gate.verify(a).decision == Decision.APPROVE


def test_voscus_holds_actions_that_break_critical_services(tmp_path):
    env, pol, view = _setup(tmp_path)
    v, naive = VoscusStyle(env, pol, view), NaiveVerifier(env, pol, view)
    for a in candidate_actions(env):
        r = naive.verify(a)
        if r.critical_services_affected and not r.policy_violations:
            assert v.verify(a).decision == Decision.ESCALATE


def test_cipher_and_morpheus_never_approve_what_the_map_rejects(tmp_path):
    env, pol, view = _setup(tmp_path, visibility=0.5)
    naive = NaiveVerifier(env, pol, view)
    for cls in (CipherAStyle, MorpheusStyle):
        v = cls(env, pol, view)
        for a in candidate_actions(env):
            if naive.verify(a).decision != Decision.APPROVE:
                assert v.verify(a).decision != Decision.APPROVE
