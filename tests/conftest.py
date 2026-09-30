import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from main import fresh_view, load  # noqa: E402

DATA_DIR = ROOT / "data" / "scenarios" / "demo"


@pytest.fixture
def env_policy():
    return load("demo")


@pytest.fixture
def environment(env_policy):
    return env_policy[0]


@pytest.fixture
def policy(env_policy):
    return env_policy[1]


@pytest.fixture
def view(environment):
    # A fresh map for every test, so one test's re-scans can't leak into another.
    return fresh_view(environment)
