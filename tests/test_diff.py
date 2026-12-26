import json
from pathlib import Path

from benchmark.convert import convert_snapshot
from iam_pe.analyzer import analyze_account
from iam_pe.cli import main
from iam_pe.diff import build_diff, diff_has_new_confirmed
from iam_pe.loader import parse_snapshot
from iam_pe.report import stable_finding_id

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"
TRUE_POSITIVE = str(CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json")
TRUE_NEGATIVE = str(CORPUS_DIR / "002-passrole-scoped-nonprivileged" / "scenario.json")
CONDITIONAL_TRUST = str(CORPUS_DIR / "006-assume-role-conditional-trust" / "scenario.json")
CONTEXT_VALUE = "arn:aws:iam::111122223333:user/carol"


def _load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _without_trust_condition(tmp_path):
    data = _load(CONDITIONAL_TRUST)
    statement = data["roles"]["lambda-admin"]["trust_policy"]["Statement"][0]
    statement.pop("Condition", None)
    path = tmp_path / "unconditional.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_stable_ids_are_deterministic_additive_and_decision_independent():
    data = _load(TRUE_POSITIVE)
    first = analyze_account(parse_snapshot(data))
    second = analyze_account(parse_snapshot(data))
    finding = first["findings"][0]
    assert finding["id"] == "F-001"
    assert finding["stable_id"].startswith("sha256:")
    assert len(finding["stable_id"]) == len("sha256:") + 64
    assert finding["stable_id"] == second["findings"][0]["stable_id"]

    conditional = _load(CONDITIONAL_TRUST)
    unconfirmed = analyze_account(parse_snapshot(conditional))
    confirmed = analyze_account(
        parse_snapshot(conditional), context={"aws:PrincipalArn": CONTEXT_VALUE}
    )
    assert unconfirmed["unconfirmed"][0]["id"] == "U-001"
    assert unconfirmed["unconfirmed"][0]["stable_id"] == confirmed["findings"][0]["stable_id"]

    # Evidence/policy names are not part of the stable ID.
    renamed = _load(TRUE_POSITIVE)
    renamed["users"]["alice"]["inline_policies"]["renamed-policy"] = renamed["users"][
        "alice"
    ]["inline_policies"].pop("dev-policy")
    renamed_report = analyze_account(parse_snapshot(renamed))
    assert renamed_report["findings"][0]["stable_id"] == finding["stable_id"]

    # Changing the source principal changes the ID while the path still exists.
    changed = _load(TRUE_POSITIVE)
    changed["users"]["alice2"] = changed["users"].pop("alice")
    changed_report = analyze_account(parse_snapshot(changed))
    assert changed_report["findings"][0]["source"] == "user:alice2"
    assert changed_report["findings"][0]["stable_id"] != finding["stable_id"]


def test_stable_finding_id_canonicalizes_action_case_and_ignores_decisions():
    steps = [
        {
            "action": "iam:PassRole",
            "resource": "arn:aws:iam::111122223333:role/x",
            "decision": "ALLOW",
        }
    ]
    other = [
        {
            "action": "IAM:PASSROLE",
            "resource": "arn:aws:iam::111122223333:role/x",
            "decision": "UNKNOWN",
        }
    ]
    assert stable_finding_id("PE-X", "user:a", "role:x", steps) == stable_finding_id(
        "PE-X", "user:a", "role:x", other
    )
    assert stable_finding_id("PE-X", "user:a", "role:x", steps) != stable_finding_id(
        "PE-Y", "user:a", "role:x", steps
    )


def test_diff_corpus_pair_reports_new_resolved_and_unchanged(capsys):
    assert main(["diff", TRUE_NEGATIVE, TRUE_POSITIVE, "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["schema"] == "iam-pe.diff.report/v1"
    assert report["summary"]["new"] == 1
    assert report["summary"]["new_confirmed"] == 1
    assert report["summary"]["new_unconfirmed"] == 0
    assert report["summary"]["resolved"] == 0
    assert report["summary"]["changed"] == 0
    assert report["summary"]["unchanged"] == 0
    assert report["unchanged_count"] == 0
    assert report["new"][0]["status"] == "confirmed"
    assert report["new"][0]["rule"] == "PE-PASSROLE-LAMBDA"
    assert report["new"][0]["source"] == "user:alice"
    assert report["new"][0]["target"] == "role:lambda-admin"
    assert report["new"][0]["stable_id"].startswith("sha256:")
    assert report["notices"]

    assert main(["diff", TRUE_POSITIVE, TRUE_NEGATIVE, "--format", "json"]) == 0
    reverse = json.loads(capsys.readouterr().out)
    assert reverse["summary"]["new"] == 0
    assert reverse["summary"]["resolved"] == 1
    assert reverse["summary"]["resolved_confirmed"] == 1
    assert reverse["resolved"][0]["status"] == "confirmed"
    assert reverse["resolved"][0]["stable_id"] == report["new"][0]["stable_id"]

    assert main(["diff", TRUE_POSITIVE, TRUE_POSITIVE, "--format", "json"]) == 0
    same = json.loads(capsys.readouterr().out)
    assert same["summary"]["unchanged"] == 1
    assert same["unchanged_count"] == 1
    assert same["new"] == []
    assert same["resolved"] == []
    assert same["changed"] == []


def test_diff_changed_status_and_fail_on_new(tmp_path, capsys):
    unconditional = _without_trust_condition(tmp_path)

    assert main(["diff", CONDITIONAL_TRUST, str(unconditional), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["changed"] == 1
    assert report["summary"]["new"] == 0
    assert report["summary"]["resolved"] == 0
    assert report["summary"]["unchanged"] == 0
    change = report["changed"][0]
    assert change["change"] == "unconfirmed->confirmed"
    assert change["before_status"] == "unconfirmed"
    assert change["after_status"] == "confirmed"
    assert change["before"]["status"] == "unconfirmed"
    assert change["after"]["status"] == "confirmed"
    assert diff_has_new_confirmed(report) is True

    assert (
        main(
            [
                "diff",
                CONDITIONAL_TRUST,
                str(unconditional),
                "--format",
                "json",
                "--fail-on-new",
            ]
        )
        == 2
    )
    capsys.readouterr()

    # A transition back to unconfirmed is a change, but not a new confirmed path.
    assert (
        main(
            [
                "diff",
                str(unconditional),
                CONDITIONAL_TRUST,
                "--format",
                "json",
                "--fail-on-new",
            ]
        )
        == 0
    )
    reverse = json.loads(capsys.readouterr().out)
    assert reverse["changed"][0]["change"] == "confirmed->unconfirmed"
    assert diff_has_new_confirmed(reverse) is False

    # A newly appearing unconfirmed path must not trigger --fail-on-new.
    assert (
        main(
            [
                "diff",
                TRUE_NEGATIVE,
                CONDITIONAL_TRUST,
                "--format",
                "json",
                "--fail-on-new",
            ]
        )
        == 0
    )
    unconfirmed_only = json.loads(capsys.readouterr().out)
    assert unconfirmed_only["summary"]["new_unconfirmed"] == 1
    assert unconfirmed_only["summary"]["new_confirmed"] == 0
    assert unconfirmed_only["new"][0]["status"] == "unconfirmed"
    assert diff_has_new_confirmed(unconfirmed_only) is False

    # A newly appearing confirmed path triggers --fail-on-new.
    assert (
        main(
            [
                "diff",
                TRUE_NEGATIVE,
                TRUE_POSITIVE,
                "--format",
                "json",
                "--fail-on-new",
            ]
        )
        == 2
    )
    capsys.readouterr()


def test_diff_accepts_aws_exports_and_paginated_lists(tmp_path, capsys):
    before_export = convert_snapshot(_load(TRUE_POSITIVE))
    after_export = convert_snapshot(_load(TRUE_NEGATIVE))
    before_path = tmp_path / "before-export.json"
    after_path = tmp_path / "after-export.json"
    before_path.write_text(json.dumps(before_export), encoding="utf-8")
    after_path.write_text(json.dumps(after_export), encoding="utf-8")

    assert main(["diff", str(before_path), str(after_path), "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["resolved_confirmed"] == 1
    assert report["resolved"][0]["rule"] == "PE-PASSROLE-LAMBDA"

    pages = [
        {
            "IsTruncated": True,
            "Marker": "next",
            "UserDetailList": before_export["UserDetailList"],
        },
        {
            "IsTruncated": False,
            "RoleDetailList": before_export["RoleDetailList"],
            "Policies": before_export.get("Policies", []),
        },
    ]
    pages_path = tmp_path / "pages.json"
    pages_path.write_text(json.dumps(pages), encoding="utf-8")
    assert main(["diff", str(pages_path), str(after_path), "--format", "json"]) == 0
    paged_report = json.loads(capsys.readouterr().out)
    assert paged_report["summary"]["resolved_confirmed"] == 1


def test_diff_context_options_match_analyze(tmp_path, capsys):
    unconditional = _without_trust_condition(tmp_path)
    context_file = tmp_path / "context.json"
    context_file.write_text(
        json.dumps({"aws:PrincipalArn": CONTEXT_VALUE}), encoding="utf-8"
    )

    # With the context supplied to both sides, both are confirmed and unchanged.
    assert (
        main(
            [
                "diff",
                CONDITIONAL_TRUST,
                str(unconditional),
                "--format",
                "json",
                "--context-file",
                str(context_file),
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["unchanged"] == 1
    assert report["summary"]["changed"] == 0

    assert (
        main(
            [
                "diff",
                CONDITIONAL_TRUST,
                str(unconditional),
                "--format",
                "json",
                "--context",
                f"aws:PrincipalArn={CONTEXT_VALUE}",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["unchanged"] == 1


def test_diff_text_and_markdown_formats(tmp_path, capsys):
    assert main(["diff", TRUE_NEGATIVE, TRUE_POSITIVE]) == 0
    text = capsys.readouterr().out
    assert "NEW:" in text
    assert "RESOLVED:" in text
    assert "CHANGED:" in text
    assert "Unchanged: 0" in text
    assert "PE-PASSROLE-LAMBDA" in text
    assert "user:alice -> role:lambda-admin" in text
    assert "Notices:" in text

    assert main(["diff", TRUE_NEGATIVE, TRUE_POSITIVE, "--format", "markdown"]) == 0
    markdown = capsys.readouterr().out
    assert markdown.startswith("# iam-pe diff:")
    assert "## NEW" in markdown
    assert "## RESOLVED" in markdown
    assert "## CHANGED" in markdown
    assert "### [CONFIRMED] PE-PASSROLE-LAMBDA" in markdown
    assert "`user:alice`" in markdown
    assert "## Notices" in markdown
    assert "_None._" in markdown

    unconditional = _without_trust_condition(tmp_path)
    assert main(["diff", CONDITIONAL_TRUST, str(unconditional), "--format", "markdown"]) == 0
    changed_markdown = capsys.readouterr().out
    assert "unconfirmed->confirmed" in changed_markdown


def test_diff_errors_exit_one(tmp_path, capsys):
    missing = tmp_path / "missing.json"
    assert main(["diff", str(missing), TRUE_POSITIVE]) == 1
    assert "error:" in capsys.readouterr().err

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["diff", str(bad), TRUE_POSITIVE]) == 1
    assert "error:" in capsys.readouterr().err

    truncated = tmp_path / "truncated.json"
    truncated.write_text(json.dumps({"IsTruncated": True, "UserDetailList": []}), encoding="utf-8")
    assert main(["diff", str(truncated), TRUE_POSITIVE]) == 1
    assert "truncated" in capsys.readouterr().err

    assert main(["diff", TRUE_POSITIVE, TRUE_NEGATIVE, "--context", "bad"]) == 1
    assert "error:" in capsys.readouterr().err
