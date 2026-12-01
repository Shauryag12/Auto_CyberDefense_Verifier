"""CAGE 4 verifier logic (no simulator needed)."""

from cage4.verifier_cage4 import CageVerifier4, parse

H = "restricted_zone_a_subnet_user_host_1"
N = "restricted_zone_a_subnet_user_host_2"
BLOCK = ("BlockTrafficZone restricted_zone_b_subnet (10.0.1.0/24) <- "
         "restricted_zone_a_subnet (10.0.2.0/24)")


def analyse(host):
    return f"Analyse {host}"


def seen(v, host, step, alert=False, malware=False):
    proc = [{"Connections": [{"local_port": 1}]}] if alert else []
    files = [{"Density": 0.9}] if malware else []
    v.beliefs.update({"blue_agent_0": {host: {"Processes": proc, "Files": files}}}, step)


def test_labels_parse():
    assert parse(f"Restore {H}") == ("Restore", H)
    assert parse(BLOCK) == ("Block", "restricted_zone_b_subnet", "restricted_zone_a_subnet")
    assert parse("Sleep") == ("Sleep", None)


def test_restoring_a_host_with_no_sign_of_the_attacker_is_blocked():
    v = CageVerifier4("aware")
    seen(v, H, 1)
    v.beliefs.note_action("Analyse", H, 1)
    assert not v.verify(f"Restore {H}", analyse).approve


def test_confirmed_malware_is_restored():
    v = CageVerifier4("aware")
    seen(v, H, 3, malware=True)
    assert v.verify(f"Restore {H}", analyse).approve


def test_an_alert_alone_triggers_a_rescan_not_a_restore():
    # Alert but no confirmed malware: the pictures disagree, and Analyse on
    # that one host settles it.
    v = CageVerifier4("aware")
    seen(v, H, 3, alert=True)
    verdict = v.verify(f"Restore {H}", analyse)
    assert not verdict.approve and verdict.substitute == f"Analyse {H}"


def test_naive_ignores_alerts():
    v = CageVerifier4("naive")
    seen(v, H, 3, alert=True)
    assert not v.verify(f"Restore {H}", analyse).approve


def test_a_zone_block_is_escalated_because_it_cuts_legitimate_traffic():
    # Even with confirmed malware in the source zone: the block breaks
    # green users' work for as long as it stays, so it isn't approved alone.
    v = CageVerifier4("aware")
    seen(v, N, 2, malware=True)
    verdict = v.verify(BLOCK, analyse)
    assert not verdict.approve and "escalate" in verdict.reason


def test_jumpy_agent_sees_only_hosts_with_live_connections():
    from cage4.run_cage4 import alerted_hosts
    raw = {"success": True,
           H: {"Processes": [{"PID": 1, "Connections": [{"local_port": 4444}]}]},
           N: {"Processes": [{"PID": 2}]},
           "other_host": {"Processes": []}}
    assert alerted_hosts(raw) == [H]


def test_a_clean_rescan_decides_even_while_the_alert_lingers():
    # Alert -> we re-scan -> the scan finds nothing, but the alert is still
    # showing. Asked again a step later, the clean scan wins.
    v = CageVerifier4("aware")
    seen(v, H, 3, alert=True)
    v.verify(f"Restore {H}", analyse)
    v.beliefs.note_action("Analyse", H, 3)
    seen(v, H, 4, alert=True)
    assert not v.verify(f"Restore {H}", analyse).approve
    seen(v, H, 5, alert=True, malware=True)
    assert v.verify(f"Restore {H}", analyse).approve
