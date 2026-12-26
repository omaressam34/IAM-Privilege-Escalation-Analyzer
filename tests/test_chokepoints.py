import json

from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    LAMBDA_TRUST,
    account,
    allow,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.chokepoints import CHOKEPOINT_CAVEAT, build_chokepoints
from iam_pe.cli import main

PASSROLE_WILDCARD = f"arn:aws:iam::{ACCOUNT_ID}:role/admin-*"
USER_ALICE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"


def _shared_passrole_snapshot():
    return snapshot(
        users={
            "alice": user(
                inline={
                    "dev-policy": policy(
                        allow("iam:PassRole", PASSROLE_WILDCARD, sid="PassAdminRoles"),
                        allow(
                            ["lambda:CreateFunction", "lambda:InvokeFunction"],
                            "*",
                            sid="ManageFunctions",
                        ),
                    )
                }
            )
        },
        roles={
            f"admin-{index}": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)
            for index in range(1, 4)
        },
    )


def _disjoint_snapshot():
    return snapshot(
        users={
            "alice": user(
                inline={
                    "alice-policy": policy(
                        allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT_ID}:role/alice-admin", sid="AlicePass"),
                        allow(
                            ["lambda:CreateFunction", "lambda:InvokeFunction"],
                            "*",
                            sid="AliceLambda",
                        ),
                    )
                }
            ),
            "bob": user(
                inline={
                    "bob-policy": policy(
                        allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT_ID}:role/bob-admin", sid="BobPass"),
                        allow(
                            ["lambda:CreateFunction", "lambda:InvokeFunction"],
                            "*",
                            sid="BobLambda",
                        ),
                    )
                }
            ),
        },
        roles={
            "alice-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST),
            "bob-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST),
        },
    )


def _fake_report(path_count):
    findings = []
    for index in range(path_count):
        enabler = {
            "id": f"policy_statement:inline:user:u{index}:p#statement[0]",
            "type": "policy_statement",
            "policy": f"inline:user:u{index}:p",
            "effect": "Allow",
            "sid": "Only",
            "statement_index": 0,
            "action": "iam:PassRole",
            "resource": "*",
            "detail": "",
            "synthetic": False,
        }
        path_id = f"sha256:{index:064x}"
        findings.append(
            {
                "id": f"F-{index + 1:03d}",
                "stable_id": path_id,
                "rule": "PE-UNKNOWN",
                "source": f"user:u{index}",
                "target": "role:admin",
                "steps": [
                    {
                        "action": "iam:PassRole",
                        "resource": "*",
                        "decision": "ALLOW",
                        "evidence": [],
                        "enablers": [enabler],
                    }
                ],
            }
        )
    return {
        "schema": "iam-pe.report/v1",
        "findings": findings,
        "unconfirmed": [],
        "summary": {"findings": len(findings), "unconfirmed": 0},
    }


def test_step_enablers_cover_policy_trust_and_boundary():
    data = snapshot(
        users={
            "alice": user(
                inline={
                    "dev-policy": policy(
                        allow("iam:PassRole", f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-admin", sid="Pass"),
                        allow(
                            ["lambda:CreateFunction", "lambda:InvokeFunction"],
                            "*",
                            sid="Lambda",
                        ),
                    )
                },
                boundary=policy(allow("*", "*", sid="BoundaryAllow")),
            )
        },
        roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
    )
    report = analyze_account(account(data))
    steps = report["findings"][0]["steps"]

    pass_enablers = steps[0]["enablers"]
    assert len(pass_enablers) == 2
    by_type = {enabler["type"]: enabler for enabler in pass_enablers}
    assert by_type["policy_statement"]["policy"] == "inline:user:alice:dev-policy"
    assert by_type["policy_statement"]["sid"] == "Pass"
    assert by_type["policy_statement"]["statement_index"] == 0
    assert by_type["policy_statement"]["action"] == "iam:PassRole"
    assert by_type["boundary"]["policy"] == "boundary:user:alice"
    assert by_type["boundary"]["sid"] == "BoundaryAllow"
    assert by_type["boundary"]["action"] == "iam:PassRole"
    assert by_type["policy_statement"]["synthetic"] is False
    assert by_type["boundary"]["synthetic"] is False
    # Existing evidence output is unchanged and does not include the boundary allow.
    assert [item["policy"] for item in steps[0]["evidence"]] == [
        "inline:user:alice:dev-policy"
    ]
    assert all("element" not in item for item in steps[0]["evidence"])

    trust_enabler = steps[-1]["enablers"][0]
    assert trust_enabler["type"] == "trust_statement"
    assert trust_enabler["policy"] == "trust:role:lambda-admin"
    assert trust_enabler["statement_index"] == 0
    assert trust_enabler["action"] == "sts:AssumeRole"
    assert trust_enabler["trust_element"] == "Service=lambda.amazonaws.com"

    # Boundary allow is actionable and, by deterministic ID tie-breaking, can
    # be selected as the single-enabler cut for this path.
    report = analyze_account(account(data), chokepoints=True)
    assert report["chokepoints"][0]["type"] == "boundary"
    assert report["chokepoints"][0]["policy"] == "boundary:user:alice"


def test_three_paths_share_one_passrole_statement_cut_set_size_one():
    data = _shared_passrole_snapshot()
    report = analyze_account(account(data), chokepoints=True)
    assert report["summary"]["findings"] == 3
    assert len(report["findings"]) == 3
    path_ids = sorted(finding["stable_id"] for finding in report["findings"])
    assert len(set(path_ids)) == 3

    # Every step exposes enablers.
    for finding in report["findings"]:
        for step in finding["steps"]:
            assert isinstance(step["enablers"], list)
            assert step["enablers"]
            assert step["enablers"][0]["type"] in {
                "policy_statement",
                "trust_statement",
                "boundary",
            }

    chokepoints = report["chokepoints"]
    assert len(chokepoints) == 1
    cut = chokepoints[0]
    assert report["chokepoint_summary"]["method"] == "exact"
    assert cut["rank"] == 1
    assert cut["type"] == "policy_statement"
    assert cut["policy"] == "inline:user:alice:dev-policy"
    assert cut["sid"] == "PassAdminRoles"
    assert cut["statement_index"] == 0
    assert cut["action"] == "iam:PassRole"
    assert set(cut["resources"]) == {
        f"arn:aws:iam::{ACCOUNT_ID}:role/admin-{index}" for index in range(1, 4)
    }
    assert cut["enabler"]["policy"] == cut["policy"]
    assert cut["closes"] == 3
    assert cut["total_paths"] == 3
    assert cut["closes_text"] == "closes 3 of 3 paths"
    assert cut["path_ids"] == path_ids
    assert set(cut["finding_ids"]) == {"F-001", "F-002", "F-003"}
    assert cut["alternative_mitigation"]
    assert "candidates to review" in cut["caveat"]
    assert "break legitimate use" in cut["caveat"]
    assert report["chokepoint_summary"]["caveat"] == CHOKEPOINT_CAVEAT


def test_disjoint_paths_need_one_enabler_each_and_ties_are_deterministic():
    data = _disjoint_snapshot()
    report = analyze_account(account(data), chokepoints=True)
    assert report["summary"]["findings"] == 2
    path_ids = sorted(finding["stable_id"] for finding in report["findings"])
    chokepoints = report["chokepoints"]
    assert len(chokepoints) == 2
    assert [entry["rank"] for entry in chokepoints] == [1, 2]
    assert all(entry["closes"] == 1 for entry in chokepoints)
    assert all(entry["total_paths"] == 2 for entry in chokepoints)
    assert sorted(path_id for entry in chokepoints for path_id in entry["path_ids"]) == path_ids
    assert {entry["policy"] for entry in chokepoints} == {
        "inline:user:alice:alice-policy",
        "inline:user:bob:bob-policy",
    }

    # Repeated runs and reversed input path ordering produce identical output.
    assert analyze_account(account(data), chokepoints=True)["chokepoints"] == chokepoints
    reversed_report = dict(report)
    reversed_report["findings"] = list(reversed(report["findings"]))
    assert build_chokepoints(reversed_report)["chokepoints"] == chokepoints


def _wrap_sets(path_enabler_names, candidates):
    """Build fake paths where each candidate set uses shared enabler IDs."""
    findings = []
    for path_index, names in enumerate(path_enabler_names):
        enablers = [
            {
                "id": f"policy_statement:inline:user:u:policy#statement[{candidates.index(name)}]",
                "type": "policy_statement",
                "policy": "inline:user:u:policy",
                "effect": "Allow",
                "sid": name,
                "statement_index": candidates.index(name),
                "action": "iam:PassRole",
                "resource": "*",
                "detail": "",
                "synthetic": False,
            }
            for name in names
        ]
        findings.append(
            {
                "id": f"F-{path_index + 1:03d}",
                "stable_id": f"sha256:{path_index:064x}",
                "rule": "PE-UNKNOWN",
                "source": f"user:u{path_index}",
                "target": "role:admin",
                "steps": [
                    {
                        "action": "iam:PassRole",
                        "resource": "*",
                        "decision": "ALLOW",
                        "evidence": [],
                        "enablers": enablers,
                    }
                ],
            }
        )
    return {
        "schema": "iam-pe.report/v1",
        "findings": findings,
        "unconfirmed": [],
        "summary": {"findings": len(findings), "unconfirmed": 0},
    }


def test_exact_solver_beats_greedy_on_small_candidate_set():
    # Greedy picks "g" (4 paths) and then "a" and "b" for the remaining two
    # paths (cut size 3); the exact minimum is the two enablers a + b.
    candidates = ["g", "a", "b", "extra1", "extra2"]
    paths = [
        ["g", "a", "extra1"],
        ["g", "a"],
        ["g", "b"],
        ["g", "b"],
        ["a"],
        ["b"],
    ]
    result = build_chokepoints(_wrap_sets(paths, candidates))
    assert result["summary"]["method"] == "exact"
    assert result["summary"]["candidate_count"] == 4
    assert [entry["sid"] for entry in result["chokepoints"]] == ["a", "b"]
    assert all(entry["closes"] == 3 for entry in result["chokepoints"])
    assert all(entry["total_paths"] == 6 for entry in result["chokepoints"])


def test_exact_threshold_is_20_and_larger_candidate_sets_use_greedy():
    exact = build_chokepoints(_fake_report(20))
    assert exact["summary"]["candidate_count"] == 20
    assert exact["summary"]["method"] == "exact"
    assert len(exact["chokepoints"]) == 20
    assert all(entry["method"] == "exact" for entry in exact["chokepoints"])

    greedy = build_chokepoints(_fake_report(21))
    assert greedy["summary"]["candidate_count"] == 21
    assert greedy["summary"]["method"] == "greedy"
    assert len(greedy["chokepoints"]) == 21
    assert all(entry["method"] == "greedy" for entry in greedy["chokepoints"])
    assert all(entry["alternative_mitigation"] is None for entry in greedy["chokepoints"])
    assert all(entry["closes"] == 1 for entry in greedy["chokepoints"])
    assert greedy["chokepoints"] == build_chokepoints(_fake_report(21))["chokepoints"]
    reversed_report = _fake_report(21)
    reversed_report["findings"] = list(reversed(reversed_report["findings"]))
    assert build_chokepoints(reversed_report)["chokepoints"] == greedy["chokepoints"]


def test_chokepoints_default_confirmed_only_and_include_unconfirmed_flag(capsys):
    conditional = "corpus/006-assume-role-conditional-trust/scenario.json"

    assert main(["analyze", conditional, "--chokepoints", "--format", "json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert "chokepoints" in report
    assert report["chokepoints"] == []
    assert report["chokepoint_summary"]["total_paths"] == 0
    assert report["chokepoint_summary"]["include_unconfirmed"] is False
    assert report["unconfirmed"][0]["steps"][1]["enablers"]

    assert (
        main(
            [
                "analyze",
                conditional,
                "--chokepoints",
                "--include-unconfirmed",
                "--format",
                "json",
            ]
        )
        == 0
    )
    included = json.loads(capsys.readouterr().out)
    assert included["chokepoint_summary"]["include_unconfirmed"] is True
    assert included["chokepoint_summary"]["total_paths"] == 1
    assert included["chokepoint_summary"]["unconfirmed_paths"] == 1
    assert len(included["chokepoints"]) == 1
    cut = included["chokepoints"][0]
    assert cut["closes"] == 1
    assert cut["total_paths"] == 1
    assert cut["path_ids"] == [included["unconfirmed"][0]["stable_id"]]


def test_chokepoints_are_opt_in_and_rendered_in_text_and_markdown(capsys):
    path = "corpus/001-passrole-lambda-admin/scenario.json"

    assert main(["analyze", path, "--format", "json"]) == 0
    default_report = json.loads(capsys.readouterr().out)
    assert "chokepoints" not in default_report
    assert default_report["findings"][0]["steps"][0]["enablers"]

    assert main(["analyze", path, "--chokepoints"]) == 0
    text = capsys.readouterr().out
    assert "Chokepoints (candidates to review; removing an enabler may break legitimate use):" in text
    assert "closes 1 of 1 paths" in text
    assert "inline:user:alice:dev-policy" in text
    assert "PassAdminRole" in text
    assert "alternative_mitigation:" in text
    assert "sha256:" in text

    assert main(["analyze", path, "--chokepoints", "--format", "markdown"]) == 0
    markdown = capsys.readouterr().out
    assert "## Chokepoints" in markdown
    assert "candidates to review" in markdown
    assert "break legitimate use" in markdown
    assert "closes 1 of 1 paths" in markdown
    assert "PassAdminRole" in markdown
    assert "Alternative mitigation" in markdown
    assert "sha256:" in markdown


def test_synthetic_post_state_enablers_are_marked_and_not_chokepoint_candidates():
    data = snapshot(
        users={
            "alice": user(
                inline={
                    "attach-policy": policy(
                        allow("iam:AttachUserPolicy", USER_ALICE_ARN, sid="AttachSelf")
                    )
                }
            )
        }
    )
    report = analyze_account(account(data), chokepoints=True)
    finding = report["findings"][0]
    synthetic = [
        enabler
        for step in finding["steps"]
        for enabler in step["enablers"]
        if enabler["synthetic"]
    ]
    assert synthetic
    assert all(enabler["policy"] == "attached:AdministratorAccess" for enabler in synthetic)
    assert len(report["chokepoints"]) == 1
    assert report["chokepoints"][0]["synthetic"] is False
    assert report["chokepoints"][0]["policy"] == "inline:user:alice:attach-policy"
