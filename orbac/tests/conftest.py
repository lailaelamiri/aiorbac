import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

from engine import OrbacEngine  # noqa: E402

DEMO = RACINE / "policies" / "demo.lp"
BH = ["business_hours"]


@pytest.fixture
def moteur(tmp_path):
    return OrbacEngine(DEMO, log_file=tmp_path / "decisions.jsonl")
