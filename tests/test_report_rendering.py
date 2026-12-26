import json
from pathlib import Path

from iam_pe.cli import main
from iam_pe.report import ANALYSIS_NOTICES

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
TRUE_POSITIVE = str(CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json")
TRUE_NEGATIVE = str(CORPUS_DIR / "002-passrole-scoped-nonprivileged" / "scenario.json")
CONDITIONAL_TRUST = str(CORPUS_DIR / "006-assume-role-conditional-trust" / "scenario.json")

REQUIRED_TOPICS = (
    "Service control policies (SCPs) are not evaluated",
    "Session policies are not evaluated",
    "Resource-based policies are not evaluated except the existing trust-policy handling",
    "Permission boundaries are only partially evaluated",
    "Confirmed paths may still be blocked by unseen controls",
)


def _assert_required_notices(text):
    for topic in REQUIRED_TOPICS:
        assert topic in text


def test_notice_list_covers_required_limitations():
    notices = list(ANALYSIS_NOTICES)
    _assert_required_notices("\n".join(notices))
    assert len(notices) == 5


def test_json_report_always_includes_notices(capsys):
    for scenario in (TRUE_POSITIVE, TRUE_NEGATIVE, CONDITIONAL_TRUST):
        assert main(["analyze", scenario, "--format", "json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["notices"] == list(ANALYSIS_NOTICES)
        _assert_required_notices("\n".join(report["notices"]))
        assert report["schema"] == "iam-pe.report/v1"
        assert "summary" in report


def test_text_report_always_includes_notices_and_warning(capsys):
    for scenario in (TRUE_POSITIVE, TRUE_NEGATIVE, CONDITIONAL_TRUST):
        assert main(["analyze", scenario]) == 0
        out = capsys.readouterr().out
        assert "Notices:" in out
        _assert_required_notices(out)
        assert "unseen controls" in out
    assert main(["analyze", TRUE_NEGATIVE]) == 0
    out = capsys.readouterr().out
    assert "No confirmed privilege-escalation paths found." in out
    _assert_required_notices(out)

    assert main(["analyze", CONDITIONAL_TRUST]) == 0
    out = capsys.readouterr().out
    assert "[U-001] UNCONFIRMED" in out
    _assert_required_notices(out)


def test_markdown_report_includes_notices_findings_and_steps(capsys):
    assert main(["analyze", TRUE_POSITIVE, "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("# iam-pe report: 001-passrole-lambda-admin")
    assert "## Notices" in out
    _assert_required_notices(out)
    assert "## Findings" in out
    assert "### [F-001] HIGH — PE-PASSROLE-LAMBDA" in out
    assert "`user:alice`" in out and "`role:lambda-admin`" in out
    assert "#### Steps" in out
    assert "**`iam:PassRole`**" in out
    assert "**ALLOW**" in out
    assert "**Remediation:**" in out
    assert "inline:user:alice:dev-policy" in out


def test_markdown_report_handles_empty_and_unconfirmed_results(capsys):
    assert main(["analyze", TRUE_NEGATIVE, "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    _assert_required_notices(out)
    assert "No confirmed privilege-escalation paths found." in out
    assert "## Unconfirmed paths" not in out

    assert main(["analyze", CONDITIONAL_TRUST, "--format", "markdown"]) == 0
    out = capsys.readouterr().out
    _assert_required_notices(out)
    assert "No confirmed privilege-escalation paths found." in out
    assert "## Unconfirmed paths" in out
    assert "### [U-001] UNCONFIRMED — PE-ASSUME-ROLE" in out
    assert "**UNKNOWN**" in out
    assert "review the conditions manually" in out
