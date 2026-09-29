import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from models.environment import Environment  # noqa: E402
from verifier.pipeline import Verifier  # noqa: E402
from verifier.policy_engine import PolicyEngine  # noqa: E402

DATA_DIR = ROOT / "data"


@pytest.fixture
def environment():
    return Environment(DATA_DIR / "environment.json")


@pytest.fixture
def policy():
    return PolicyEngine(DATA_DIR / "policies.json")


@pytest.fixture
def verifier(environment, policy):
    return Verifier(environment, policy)
