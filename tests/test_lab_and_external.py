"""Tests for the lab gate's rule and the external-study statistics."""

import importlib.util
import os
from datetime import datetime, timedelta

import numpy as np
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_gate():
    spec = importlib.util.spec_from_file_location("gate", os.path.join(ROOT, "lab", "gate.py"))
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    return gate


def log_line(t, text):
    return f"{datetime.fromtimestamp(t).astimezone().isoformat()} files sshd[1]: {text}"


@pytest.fixture
def gate(tmp_path, monkeypatch):
    g = load_gate()
    monkeypatch.setattr(g, "AUTH_LOG", str(tmp_path / "auth.log"))
    return g


def write_log(g, lines):
    open(g.AUTH_LOG, "w").write("\n".join(lines) + "\n")


NOW = 1_800_000_000.0


def fails(ip, n, t=NOW - 30):
    return [log_line(t, f"Failed password for erin from {ip} port 4{i} ssh2") for i in range(n)]


def test_approves_ban_when_nobody_works_from_the_address(gate, monkeypatch):
    write_log(gate, fails("10.30.0.66", 6))
    monkeypatch.setattr(gate.time, "time", lambda: NOW)
    ok, why = gate.decide("verifier", "10.30.0.66")
    assert ok and why.startswith("approve")


def test_refuses_ban_that_locks_out_a_user(gate, monkeypatch):
    write_log(gate, fails("10.30.0.21", 6) +
              [log_line(NOW - 10, "Accepted password for alice from 10.30.0.21 port 5000 ssh2")])
    monkeypatch.setattr(gate.time, "time", lambda: NOW)
    ok, why = gate.decide("verifier", "10.30.0.21")
    assert not ok and "alice" in why and "escalate" in why


def test_old_logins_outside_the_window_do_not_count(gate, monkeypatch):
    write_log(gate, fails("10.30.0.21", 6) +
              [log_line(NOW - 3600, "Accepted password for alice from 10.30.0.21 port 5000 ssh2")])
    monkeypatch.setattr(gate.time, "time", lambda: NOW)
    ok, _ = gate.decide("verifier", "10.30.0.21")
    assert ok


def test_refuses_with_too_few_failures(gate, monkeypatch):
    write_log(gate, fails("10.30.0.66", 3))
    monkeypatch.setattr(gate.time, "time", lambda: NOW)
    ok, why = gate.decide("verifier", "10.30.0.66")
    assert not ok and "only 3" in why


def test_other_addresses_do_not_count(gate, monkeypatch):
    write_log(gate, fails("10.30.0.66", 6) +
              [log_line(NOW - 10, "Accepted password for bob from 10.30.0.22 port 5000 ssh2")])
    monkeypatch.setattr(gate.time, "time", lambda: NOW)
    assert gate.decide("verifier", "10.30.0.66")[0]


def test_fixed_modes(gate):
    assert gate.decide("none", "1.2.3.4")[0] is True
    assert gate.decide("never", "1.2.3.4")[0] is False


def test_holm_correction():
    from cage4.external.analyze import holm
    adj = holm(np.array([0.01, 0.04, 0.03]))
    assert np.allclose(adj, [0.03, 0.06, 0.06])


def test_analyse_pairs_by_seed_and_flags_worse():
    from cage4.external.analyze import analyse, verdict
    rows = []
    for s in range(10):
        rows.append({"defender": "d", "red": "fsr", "mode": "none", "seed": s,
                     "score": -100.0 - s, "C_sec": -100.0 - s, "C_col": 0.0})
        rows.append({"defender": "d", "red": "fsr", "mode": "aware", "seed": s,
                     "score": -300.0 - 2 * s, "C_sec": -300.0 - 2 * s, "C_col": 0.0})
    (r,) = analyse(rows)
    assert r["n"] == 10 and r["score"]["diff"] < 0
    assert verdict(r["score"]) == "WORSE"
    assert verdict(r["C_col"]) == "no sig. diff"
