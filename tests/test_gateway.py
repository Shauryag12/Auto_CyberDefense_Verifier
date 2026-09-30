"""The full loop: interception, execution, post-execution checks, rollback, learning."""

from main import build_gateway
from models.action import Action

TIMELINE = [
    Action("ISOLATE_HOST", "employee_pc"),
    Action("BLOCK_CONNECTION", "web_server", source="jump_box"),
    Action("ISOLATE_HOST", "jump_box"),
]


def run(kind, environment, policy):
    gateway = build_gateway(kind, environment, policy)
    for action in TIMELINE:
        gateway.submit(action)
    return gateway


def test_naive_breaks_payroll_then_rolls_back_and_learns(environment, policy):
    g = run("naive", environment, policy)
    first = g.audit_log[0]
    assert first.executed and first.rolled_back
    assert "payroll_export" in first.discrepancy
    assert any("payroll_export needs employee_pc" in item for item in first.learned)
    # The rollback put employee_pc back, so the live map mustn't think it's gone.
    assert Action("ISOLATE_HOST", "employee_pc") not in g.view.executed_actions


def test_naive_executes_an_ineffective_block_and_learns_the_route(environment, policy):
    second = run("naive", environment, policy).audit_log[1]
    assert second.executed and "attacker still reaches" in second.discrepancy
    assert any("jump_box -> database" in item for item in second.learned)


def test_aware_causes_no_outages_and_no_ineffective_actions(environment, policy):
    log = run("aware", environment, policy).audit_log
    assert [r.decision for r in log] == ["ESCALATE", "ESCALATE", "APPROVE"]
    assert all("prediction matched reality" in r.discrepancy for r in log if r.executed)
    assert not any(r.rolled_back for r in log)


def test_aware_reuses_what_it_learned(environment, policy):
    # By step 3 both blind spots were already scanned in steps 1-2,
    # so the final approval needs no new evidence.
    log = run("aware", environment, policy).audit_log
    assert log[2].rescans_before_decision == 0


def test_escalations_go_to_the_human_queue_and_never_execute(environment, policy):
    g = run("aware", environment, policy)
    assert len(g.human_queue) == 2
    assert not any(r.executed for r in g.audit_log if r.queued_for_human)
