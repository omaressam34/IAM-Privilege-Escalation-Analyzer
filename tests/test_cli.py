import json
from pathlib import Path

from iam_pe.cli import main

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
TRUE_POSITIVE = str(CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json")
TRUE_NEGATIVE = str(CORPUS_DIR / "002-passrole-scoped-nonprivileged" / "scenario.json")


def test_analyze_json_output(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "iam-pe.report/v1"
    assert report["summary"] == {"findings": 1, "unconfirmed": 0}
    finding = report["findings"][0]
    assert finding["rule"] == "PE-PASSROLE-LAMBDA"
    assert finding["source"] == "user:alice"
    assert finding["target"] == "role:lambda-admin"
    assert finding["path"] == ["user:alice", "role:lambda-admin"]
    assert [step["decision"] for step in finding["steps"]] == ["ALLOW"] * 4
    assert finding["steps"][0]["evidence"][0]["sid"] == "PassAdminRole"


def test_fail_on_finding_exit_code(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--fail-on-finding"]) == 2
    capsys.readouterr()
    assert main(["analyze", TRUE_NEGATIVE, "--fail-on-finding"]) == 0
    assert "No confirmed privilege-escalation paths found." in capsys.readouterr().out


def test_text_output_lists_steps(capsys):
    assert main(["analyze", TRUE_POSITIVE]) == 0
    out = capsys.readouterr().out
    assert "[F-001] HIGH  PE-PASSROLE-LAMBDA" in out
    assert "user:alice -> role:lambda-admin" in out
    assert "iam:PassRole" in out
    assert "remediation:" in out


def test_mermaid_output(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--format", "mermaid"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("flowchart LR")
    assert "-->|PE-PASSROLE-LAMBDA|" in out


def test_list_rules(capsys):
    assert main(["list-rules"]) == 0
    assert "PE-PASSROLE-LAMBDA" in capsys.readouterr().out


def test_missing_file_returns_error(capsys):
    assert main(["analyze", "does-not-exist.json"]) == 1
    assert "error:" in capsys.readouterr().err


def test_invalid_snapshot_returns_error(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text('{"schema": "nope"}', encoding="utf-8")
    assert main(["analyze", str(bad)]) == 1
    assert "unsupported schema" in capsys.readouterr().err
