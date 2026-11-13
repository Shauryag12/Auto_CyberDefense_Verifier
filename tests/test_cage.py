"""The CAGE verifier's rules and the PyTorch-free agent loader.

These run without CybORG installed: they test our logic, not the simulator.
"""

from pathlib import Path

import numpy as np

from cage.cardiff_agent import ActorNumpy, load_state_dict
from cage.verifier_cage import (NONE, PRIV, USER, BeliefMap, CageAction, CageVerifier, judge,
                                oracle_from_outcomes, outage, time_critical)
from models.verification_result import Decision

MODELS = Path(__file__).resolve().parent.parent / "cage" / "vendor" / "cardiff" / "models"


def restore(host):
    return CageAction(132, "Restore", host)


def test_outage_model():
    lost, critical = outage("Op_Server0")
    assert "operations" in critical
    # Losing one of the two enterprise servers doesn't stop staff logging in.
    assert outage("Enterprise0")[1] == []
    assert "staff_login" not in outage("Enterprise0")[0]


def test_restore_rules():
    clean = {h: NONE for h in ("Op_Server0", "Enterprise2", "User1")}
    assert judge(restore("User1"), clean)[0] == Decision.REJECT
    assert judge(restore("User1"), {**clean, "User1": PRIV})[0] == Decision.APPROVE
    # User-level attacker on a host whose outage is critical: Remove would do.
    assert judge(restore("Op_Server0"), {**clean, "Op_Server0": USER})[0] == Decision.ESCALATE
    # ...unless it's urgent: then a Remove isn't a safe substitute.
    assert judge(restore("Op_Server0"), {**clean, "Op_Server0": USER}, urgent=True)[0] == Decision.APPROVE


def test_side_effect_free_actions_pass():
    v = CageVerifier("aware")
    for kind in ("Analyse", "Remove", "Sleep", "Decoy"):
        assert v.verify(CageAction(5, kind, "User1")).decision == Decision.APPROVE


def test_hidden_escalation_is_the_worst_case():
    b = BeliefMap()
    info = {h: ["", "", h, "None", "No"] for h in b.hosts}
    b.update(info, 0)
    info["User1"] = ["", "", "User1", "Exploit", "User"]
    b.update(info, 1)
    info["User1"] = ["", "", "User1", "None", "User"]
    b.update(info, 4)
    # The table says "User", but escalation is invisible to monitoring.
    assert b.picture("known")["User1"] == USER
    assert b.picture("worst_case")["User1"] == PRIV
    # The attacker next door: hosts one step closer to the server are suspect.
    assert b.picture("worst_case")["Enterprise1"] == PRIV


def test_time_critical_hosts():
    assert time_critical("Enterprise2") and time_critical("Op_Server0")
    assert not time_critical("User3")


def test_oracle_from_outcomes():
    a = restore("User1")
    assert oracle_from_outcomes(a, gain_action=-1.0, gain_remove=0.0) == Decision.REJECT
    assert oracle_from_outcomes(a, gain_action=5.0, gain_remove=0.0) == Decision.APPROVE
    crit = restore("Op_Server0")
    assert oracle_from_outcomes(crit, gain_action=5.0, gain_remove=6.0) == Decision.ESCALATE


def test_cardiff_weights_load_without_pytorch():
    sd = load_state_dict(MODELS / "bline" / "model.pth")
    assert sd["actor.0.weight"].shape == (64, 62)
    assert sd["actor.4.weight"].shape == (36, 64)
    p = ActorNumpy(sd).probs(np.zeros(62, dtype=np.float32))
    assert abs(p.sum() - 1) < 1e-5 and p.shape == (36,)


def _workstation_compromised(v):
    b = v.beliefs
    b.step = 20
    b.hosts["User1"].shown, b.hosts["User1"].exploit_step = "User", 15


def test_a_compromised_neighbour_alone_is_not_urgent():
    # A workstation next to Enterprise1 is compromised, but Enterprise1 itself
    # looks clean and has been for a long time. The worst case still says it
    # might be taken (the attacker is next door), so the pictures disagree.
    # The verifier should weigh its confidence, not wave the Restore through
    # as "urgent": B_line nearly always holds a workstation, so treating that
    # as urgency approved Restores that did nothing.
    strict = CageVerifier("aware")
    _workstation_compromised(strict)
    assert strict.verify(restore("Enterprise1")).decision == Decision.REJECT

    old = CageVerifier("aware", strict_urgency=False)
    _workstation_compromised(old)
    assert old.verify(restore("Enterprise1")).decision == Decision.APPROVE


def test_one_hop_from_the_server_is_always_urgent():
    v = CageVerifier("aware")
    _workstation_compromised(v)
    # Enterprise2 looks clean, but Enterprise1 next to it is compromised.
    # One step from the server there's no time to check first.
    v.beliefs.hosts["Enterprise1"].shown, v.beliefs.hosts["Enterprise1"].exploit_step = "User", 15
    verdict = v.verify(restore("Enterprise2"))
    assert "time-critical" in verdict.reason and verdict.decision == Decision.APPROVE
