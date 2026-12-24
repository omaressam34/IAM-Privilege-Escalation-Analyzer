import json
from pathlib import Path

import pytest

from iam_pe.analyzer import analyze_account
from iam_pe.loader import load_snapshot

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
SCENARIOS = sorted(CORPUS_DIR.glob("*/scenario.json"))


def test_corpus_is_not_empty():
    assert len(SCENARIOS) >= 3


@pytest.mark.parametrize("scenario_path", SCENARIOS, ids=lambda p: p.parent.name)
def test_corpus_matches_ground_truth(scenario_path: Path):
    account = load_snapshot(scenario_path)
    expected = json.loads((scenario_path.parent / "expected.json").read_text(encoding="utf-8"))

    report = analyze_account(account)

    actual_paths = {(f["source"], f["target"], f["rule"]) for f in report["findings"]}
    expected_paths = {(p["source"], p["target"], p["rule"]) for p in expected["confirmed_paths"]}

    assert actual_paths == expected_paths
    assert (len(report["findings"]) > 0) is expected["escalation"]
    assert (len(report["unconfirmed"]) > 0) is expected["unconfirmed"]
