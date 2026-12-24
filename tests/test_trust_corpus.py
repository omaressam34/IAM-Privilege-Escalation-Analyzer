import json
from pathlib import Path

import pytest

from iam_pe.loader import load_snapshot
from iam_pe.trust import analyze_trust

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
SCENARIOS = sorted(CORPUS_DIR.glob("*/scenario.json"))


def _with_trust_labels():
    selected = []
    for scenario_path in SCENARIOS:
        expected = json.loads((scenario_path.parent / "expected.json").read_text(encoding="utf-8"))
        if "trust" in expected:
            selected.append((scenario_path, expected))
    return selected


TRUST_SCENARIOS = _with_trust_labels()


def test_trust_corpus_is_not_empty():
    assert len(TRUST_SCENARIOS) >= 9


@pytest.mark.parametrize(
    "scenario_path,expected",
    TRUST_SCENARIOS,
    ids=[path.parent.name for path, _ in TRUST_SCENARIOS],
)
def test_trust_corpus_matches_ground_truth(scenario_path: Path, expected: dict):
    account = load_snapshot(scenario_path)
    report = analyze_trust(account)

    actual = [
        {
            "role": role["role"],
            "exposure": role["exposure"],
            "restrictions": role["restrictions"],
            "advisories": role["advisories"],
            "services": role["services"],
        }
        for role in report["roles"]
    ]
    assert actual == expected["trust"]
