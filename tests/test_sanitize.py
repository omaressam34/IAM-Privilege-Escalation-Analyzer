import fnmatch
import json
from pathlib import Path

from benchmark.convert import convert_snapshot
from iam_pe.analyzer import analyze_account
from iam_pe.aws_import import convert_authorization_details
from iam_pe.cli import main
from iam_pe.loader import parse_snapshot
from iam_pe.sanitize import SANITIZE_MAP_SCHEMA, sanitize_document

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"


def _snapshot():
    return {
        "schema": "iam-pe.snapshot/v1",
        "name": "sanitize-test-alice",
        "account_id": "111122223333",
        "region": "us-east-1",
        "users": {
            "alice": {
                "inline_policies": {
                    "alice-policy": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "Pass",
                                "Effect": "Allow",
                                "Action": "iam:PassRole",
                                "Resource": "arn:aws:iam::111122223333:role/ci-admin",
                            },
                            {
                                "Sid": "Self",
                                "Effect": "Allow",
                                "Action": "iam:CreateAccessKey",
                                "Resource": "arn:aws:iam::111122223333:user/alice",
                                "Condition": {
                                    "ArnLike": {
                                        "aws:PrincipalArn": "arn:aws:iam::111122223333:role/ci-*"
                                    }
                                },
                            },
                            {
                                "Sid": "PolicyPath",
                                "Effect": "Allow",
                                "Action": "iam:CreatePolicyVersion",
                                "Resource": "arn:aws:iam::111122223333:policy/team/Shared",
                            },
                            {
                                "Sid": "Variable",
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::public-reports/${aws:username}",
                            },
                        ],
                    }
                },
                "managed_policies": ["Shared"],
                "groups": ["admins"],
            }
        },
        "groups": {
            "admins": {
                "inline_policies": {},
                "managed_policies": ["Shared"],
            }
        },
        "roles": {
            "ci-admin": {
                "trust_policy": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::111122223333:user/alice"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
                "inline_policies": {
                    "admin": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {"Effect": "Allow", "Action": "*", "Resource": "*"}
                        ],
                    }
                },
                "managed_policies": [],
            }
        },
        "managed_policies": {
            "Shared": {
                "arn": "arn:aws:iam::111122223333:policy/Shared",
                "default_version": "v1",
                "versions": {
                    "v1": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::public-reports/*",
                            }
                        ],
                    }
                },
            }
        },
        "functions": {},
        "instance_profiles": {},
    }


def _verdict_shape(report):
    def finding_shape(item):
        def kind(value):
            return "admin-equivalent" if value == "admin-equivalent" else value.split(":", 1)[0]

        return (
            item["rule"],
            kind(item["source"]),
            kind(item["target"]),
            tuple((step["action"], step["decision"]) for step in item["steps"]),
        )

    return (
        report["summary"],
        tuple(finding_shape(item) for item in report["findings"]),
        tuple(finding_shape(item) for item in report["unconfirmed"]),
    )


def test_sanitize_snapshot_is_deterministic_consistent_and_structure_preserving():
    original = _snapshot()
    sanitized, mapping = sanitize_document(original)
    again, mapping_again = sanitize_document(original)

    assert sanitized == again
    assert mapping == mapping_again
    assert mapping["schema"] == SANITIZE_MAP_SCHEMA
    assert mapping["accounts"]["111122223333"] != "111122223333"
    assert mapping["names"]["alice"] != "alice"
    assert mapping["names"]["ci-admin"] != "ci-admin"
    assert mapping["names"]["Shared"] != "Shared"

    serialized = json.dumps(sanitized)
    for secret in (
        "111122223333",
        "alice",
        "ci-admin",
        "Shared",
        "admins",
        "alice-policy",
        "sanitize-test-alice",
    ):
        assert secret not in serialized
    assert sanitized["account_id"] == mapping["accounts"]["111122223333"]

    mapped_user = mapping["names"]["alice"]
    mapped_role = mapping["names"]["ci-admin"]
    mapped_group = mapping["names"]["admins"]
    mapped_policy = mapping["names"]["Shared"]
    mapped_account = mapping["accounts"]["111122223333"]

    assert set(sanitized["users"]) == {mapped_user}
    assert set(sanitized["roles"]) == {mapped_role}
    assert set(sanitized["groups"]) == {mapped_group}
    assert set(sanitized["managed_policies"]) == {mapped_policy}
    assert sanitized["users"][mapped_user]["groups"] == [mapped_group]
    assert sanitized["users"][mapped_user]["managed_policies"] == [mapped_policy]

    policy = sanitized["users"][mapped_user]["inline_policies"][mapping["names"]["alice-policy"]]
    statements = policy["Statement"]
    assert statements[0]["Resource"] == f"arn:aws:iam::{mapped_account}:role/{mapped_role}"
    assert statements[1]["Resource"] == f"arn:aws:iam::{mapped_account}:user/{mapped_user}"
    pattern_arn = statements[1]["Condition"]["ArnLike"]["aws:PrincipalArn"]
    pattern_name = pattern_arn.rsplit("/", 1)[1]
    assert fnmatch.fnmatchcase(mapped_role, pattern_name)

    policy_path_arn = statements[2]["Resource"]
    assert policy_path_arn.startswith(f"arn:aws:iam::{mapped_account}:policy/")
    assert policy_path_arn.count("/") == 2
    assert policy_path_arn.rsplit("/", 1)[1] == mapped_policy
    assert "/team/" not in policy_path_arn
    assert statements[3]["Resource"].endswith("/${aws:username}")

    trust = sanitized["roles"][mapped_role]["trust_policy"]["Statement"][0]
    assert trust["Principal"]["AWS"] == f"arn:aws:iam::{mapped_account}:user/{mapped_user}"
    assert sanitized["managed_policies"][mapped_policy]["arn"] == (
        f"arn:aws:iam::{mapped_account}:policy/{mapped_policy}"
    )
    parse_snapshot(sanitized)


def test_sanitize_corpus_round_trip_preserves_analyze_verdicts():
    scenario_paths = sorted(CORPUS_DIR.glob("*/scenario.json"))
    assert len(scenario_paths) >= 148
    for scenario_path in scenario_paths:
        original = json.loads(scenario_path.read_text(encoding="utf-8"))
        sanitized, _ = sanitize_document(original)
        original_report = analyze_account(parse_snapshot(original))
        sanitized_report = analyze_account(parse_snapshot(sanitized))
        assert _verdict_shape(sanitized_report) == _verdict_shape(original_report), scenario_path


def test_sanitize_aws_export_and_paginated_list_round_trip():
    original = json.loads(
        (CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json").read_text(encoding="utf-8")
    )
    export = convert_snapshot(original)
    sanitized_export, mapping = sanitize_document(export)
    serialized = json.dumps(sanitized_export)
    assert "111122223333" not in serialized
    assert "alice" not in serialized
    assert "lambda-admin" not in serialized

    sanitized_snapshot, _ = convert_authorization_details(sanitized_export, name="sanitized")
    original_report = analyze_account(parse_snapshot(original))
    sanitized_report = analyze_account(parse_snapshot(sanitized_snapshot))
    assert _verdict_shape(sanitized_report) == _verdict_shape(original_report)

    pages = [
        {"UserDetailList": export["UserDetailList"]},
        {
            "RoleDetailList": export["RoleDetailList"],
            "Policies": export.get("Policies", []),
        },
    ]
    sanitized_pages, page_mapping = sanitize_document(pages)
    assert isinstance(sanitized_pages, list)
    assert len(sanitized_pages) == 2
    assert page_mapping == mapping


def test_sanitize_policy_document_string():
    raw = {
        "PolicyDocument": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": "iam:PassRole",
                        "Resource": "arn:aws:iam::111122223333:role/ci-admin",
                    }
                ],
            }
        )
    }
    sanitized, mapping = sanitize_document(raw)
    assert "111122223333" not in sanitized["PolicyDocument"]
    assert "ci-admin" not in sanitized["PolicyDocument"]
    assert mapping["names"]["ci-admin"] in sanitized["PolicyDocument"]


def test_cli_sanitize_writes_output_and_map_file_and_warns(tmp_path, capsys):
    input_path = tmp_path / "input.json"
    output_path = tmp_path / "output.json"
    map_path = tmp_path / "local.map.json"
    input_path.write_text(json.dumps(_snapshot()), encoding="utf-8")

    code = main(
        ["sanitize", str(input_path), "-o", str(output_path), "--map-file", str(map_path)]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == ""
    assert "never commit" in captured.err
    assert "warning:" in captured.err

    first = output_path.read_text(encoding="utf-8")
    assert "111122223333" not in first
    map_doc = json.loads(map_path.read_text(encoding="utf-8"))
    assert map_doc["accounts"]["111122223333"]
    assert map_doc["names"]["alice"]

    second = main(["sanitize", str(input_path)])
    captured = capsys.readouterr()
    assert second == 0
    assert captured.out == first
    assert captured.err == ""

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["sanitize", str(bad)]) == 1
    assert "error:" in capsys.readouterr().err

    unsupported = tmp_path / "unsupported.json"
    unsupported.write_text(json.dumps([1, 2]), encoding="utf-8")
    assert main(["sanitize", str(unsupported)]) == 1
    assert "error:" in capsys.readouterr().err
