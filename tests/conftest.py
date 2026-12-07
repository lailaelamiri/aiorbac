import sys
from pathlib import Path

import pytest

RACINE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RACINE))

from engine import AiOrbacEngine  # noqa: E402

LAB = RACINE / "policies" / "lab.lp"
PROC = RACINE / "policies" / "procurement.lp"
HO = ["heures_ouvrees"]
BH = ["business_hours"]
HUMAIN = "trusted_human_user"
AGENT = "trusted_internal_agent"


@pytest.fixture
def lab(tmp_path):
    return AiOrbacEngine(LAB, log_file=tmp_path / "decisions.jsonl")


@pytest.fixture
def proc(tmp_path):
    return AiOrbacEngine(PROC, log_file=tmp_path / "decisions.jsonl")
