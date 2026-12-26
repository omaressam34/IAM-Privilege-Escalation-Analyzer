import json
from pathlib import Path
from urllib.parse import quote

import pytest

from benchmark.convert import convert_snapshot
from iam_pe.analyzer import analyze_account
from iam_pe.aws_import import AuthorizationDetailsError, convert_authorization_details
from iam_pe.cli import main
from iam_pe.loader import SNAPSHOT_SCHEMA, parse_snapshot
from iam_pe.rules.create_policy_version import CreatePolicyVersionRule
from iam_pe.targets import is_privileged

ACCOUNT = "111122223333"
OTHER_ACCOUNT = "999988887777"
ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}
S3_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}
BOUNDARY_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
    ],
}
LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

CORPUS_DIR = Path(__file__).resolve().parent.parent / "corpus"


def _policy_entry(name: str, arn: str, versions: dict[str, dict], default: str) -> dict:
    return {
        "PolicyName": name,
        "Arn": arn,
        "DefaultVersionId": default,
        "PolicyVersionList": [
            {
                "VersionId": version_id,
                "IsDefaultVersion": version_id == default,
                "Document": document,
            }
            for version_id, document in versions.items()
        ],
    }


def _full_export() -> dict:
    return {
        "UserDetailList": [
            {
                "Path": "/",
                "UserName": "alice",
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
                "UserPolicyList": [
                    {
                        "PolicyName": "inline-allow",
                        "PolicyDocument": S3_DOC,
                    }
                ],
                "GroupList": ["admins"],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "DevPolicy",
                        "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/DevPolicy",
                    },
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    },
                ],
                "PermissionsBoundary": {
                    "PermissionsBoundaryType": "Policy",
                    "PermissionsBoundaryArn": f"arn:aws:iam::{ACCOUNT}:policy/Boundary",
                },
            }
        ],
        "GroupDetailList": [
            {
                "GroupName": "admins",
                "Arn": f"arn:aws:iam::{ACCOUNT}:group/admins",
                "GroupPolicyList": [
                    {"PolicyName": "group-inline", "PolicyDocument": S3_DOC}
                ],
                "AttachedManagedPolicies": [],
            }
        ],
        "RoleDetailList": [
            {
                "RoleName": "lambda-admin",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/lambda-admin",
                "AssumeRolePolicyDocument": LAMBDA_TRUST,
                "RolePolicyList": [
                    {"PolicyName": "role-inline", "PolicyDocument": S3_DOC}
                ],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "DevPolicy",
                        "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/DevPolicy",
                    }
                ],
                "InstanceProfileList": [
                    {
                        "InstanceProfileName": "admin-profile",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:instance-profile/admin-profile",
                        "Roles": [
                            {
                                "RoleName": "lambda-admin",
                                "Arn": f"arn:aws:iam::{ACCOUNT}:role/lambda-admin",
                            }
                        ],
                    }
                ],
            }
        ],
        "Policies": [
            _policy_entry(
                "DevPolicy",
                f"arn:aws:iam::{ACCOUNT}:policy/DevPolicy",
                {"v1": S3_DOC, "v2": ADMIN_DOC},
                "v2",
            ),
            _policy_entry(
                "AdministratorAccess",
                "arn:aws:iam::aws:policy/AdministratorAccess",
                {"v1": ADMIN_DOC},
                "v1",
            ),
            _policy_entry(
                "Boundary",
                f"arn:aws:iam::{ACCOUNT}:policy/Boundary",
                {"v1": BOUNDARY_DOC},
                "v1",
            ),
        ],
    }


def test_converts_full_authorization_details_export():
    snapshot, warnings = convert_authorization_details(
        _full_export(), name="imported-account"
    )
    assert snapshot["schema"] == SNAPSHOT_SCHEMA
    assert snapshot["name"] == "imported-account"
    assert snapshot["account_id"] == ACCOUNT
    assert snapshot["region"] == "us-east-1"

    alice = snapshot["users"]["alice"]
    assert set(alice["inline_policies"]) == {"inline-allow"}
    assert alice["managed_policies"] == ["AdministratorAccess", "DevPolicy"]
    assert alice["groups"] == ["admins"]
    assert alice["boundary"] == BOUNDARY_DOC

    assert snapshot["groups"]["admins"]["inline_policies"]["group-inline"] == S3_DOC
    role = snapshot["roles"]["lambda-admin"]
    assert role["trust_policy"] == LAMBDA_TRUST
    assert role["managed_policies"] == ["DevPolicy"]
    assert role["inline_policies"]["role-inline"] == S3_DOC

    dev_policy = snapshot["managed_policies"]["DevPolicy"]
    assert dev_policy["arn"] == f"arn:aws:iam::{ACCOUNT}:policy/DevPolicy"
    assert dev_policy["default_version"] == "v2"
    assert dev_policy["versions"] == {"v1": S3_DOC, "v2": ADMIN_DOC}
    assert snapshot["managed_policies"]["AdministratorAccess"]["arn"] == (
        "arn:aws:iam::aws:policy/AdministratorAccess"
    )
    assert snapshot["instance_profiles"] == {"admin-profile": "lambda-admin"}

    assert any("login profiles" in warning for warning in warnings)
    assert any("Lambda functions" in warning for warning in warnings)

    account = parse_snapshot(snapshot)
    alice_principal = account.principals["user:alice"]
    assert alice_principal.boundary is not None
    assert set(alice_principal.managed_policies) == {"AdministratorAccess", "DevPolicy"}
    aws_policy = account.managed_policies["AdministratorAccess"]
    assert aws_policy.is_aws_managed is True
    assert account.managed_policies["DevPolicy"].is_aws_managed is False
    assert account.instance_profiles_present is True
    assert account.instance_profiles["admin-profile"].role_id == "role:lambda-admin"


def test_policy_name_collisions_missing_references_and_group_stubs_warn():
    data = {
        "UserDetailList": [
            {
                "UserName": "alice",
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/alice",
                "GroupList": ["ghosts"],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "Shared",
                        "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/b/Shared",
                    },
                    {
                        "PolicyName": "Missing",
                        "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/Missing",
                    },
                ],
                "PermissionsBoundary": {
                    "PermissionsBoundaryType": "Policy",
                    "PermissionsBoundaryArn": f"arn:aws:iam::{ACCOUNT}:policy/NoBoundary",
                },
            },
            {
                "UserName": "bob",
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/bob",
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "Shared",
                        "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/a/Shared",
                    }
                ],
            },
        ],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [
            _policy_entry(
                "Shared",
                f"arn:aws:iam::{ACCOUNT}:policy/a/Shared",
                {"v1": S3_DOC},
                "v1",
            ),
            _policy_entry(
                "Shared",
                f"arn:aws:iam::{ACCOUNT}:policy/b/Shared",
                {"v1": ADMIN_DOC},
                "v1",
            ),
        ],
    }
    snapshot, warnings = convert_authorization_details(data, name="collisions")
    assert snapshot["users"]["alice"]["managed_policies"] == ["Shared#2"]
    assert snapshot["users"]["bob"]["managed_policies"] == ["Shared"]
    assert snapshot["managed_policies"]["Shared"]["arn"] == (
        f"arn:aws:iam::{ACCOUNT}:policy/a/Shared"
    )
    assert snapshot["managed_policies"]["Shared#2"]["arn"] == (
        f"arn:aws:iam::{ACCOUNT}:policy/b/Shared"
    )
    assert snapshot["users"]["alice"]["groups"] == ["ghosts"]
    assert snapshot["groups"]["ghosts"] == {"inline_policies": {}, "managed_policies": []}
    assert "boundary" not in snapshot["users"]["alice"]
    warnings_text = "\n".join(warnings)
    assert "group 'ghosts' is not present" in warnings_text
    assert "attached managed policy" in warnings_text and "Missing" in warnings_text
    assert "NoBoundary" in warnings_text

    account = parse_snapshot(snapshot)
    # alice has the admin policy version via Shared#2 and no boundary.
    assert is_privileged(account, account.principals["user:alice"])
    assert not is_privileged(account, account.principals["user:bob"])


def test_json_string_and_url_encoded_policy_documents_are_parsed():
    encoded = quote(json.dumps(ADMIN_DOC))
    data = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [
            {
                "RoleName": "r",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/r",
                "AssumeRolePolicyDocument": json.dumps(LAMBDA_TRUST),
                "RolePolicyList": [
                    {"PolicyName": "inline", "PolicyDocument": json.dumps(S3_DOC)}
                ],
                "AttachedManagedPolicies": [],
                "InstanceProfileList": [],
            }
        ],
        "Policies": [
            {
                "PolicyName": "P",
                "Arn": f"arn:aws:iam::{ACCOUNT}:policy/P",
                "DefaultVersionId": "v1",
                "PolicyVersionList": [
                    {"VersionId": "v1", "IsDefaultVersion": True, "Document": encoded}
                ],
            }
        ],
    }
    snapshot, _ = convert_authorization_details(
        data, name="encoded", account_id=ACCOUNT, region="eu-west-1"
    )
    assert snapshot["roles"]["r"]["trust_policy"] == LAMBDA_TRUST
    assert snapshot["roles"]["r"]["inline_policies"]["inline"] == S3_DOC
    assert snapshot["managed_policies"]["P"]["versions"]["v1"] == ADMIN_DOC
    assert snapshot["region"] == "eu-west-1"
    parse_snapshot(snapshot)


def test_aws_managed_policy_is_not_a_create_policy_version_target():
    export = {
        "UserDetailList": [
            {
                "UserName": "bob",
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/bob",
                "UserPolicyList": [
                    {
                        "PolicyName": "p",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": "iam:CreatePolicyVersion",
                                    "Resource": "*",
                                }
                            ],
                        },
                    }
                ],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "ReadOnlyAccess",
                        "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                    }
                ],
            }
        ],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [
            _policy_entry(
                "ReadOnlyAccess",
                "arn:aws:iam::aws:policy/ReadOnlyAccess",
                {"v1": S3_DOC},
                "v1",
            )
        ],
    }
    snapshot, _ = convert_authorization_details(export, name="aws-managed")
    account = parse_snapshot(snapshot)
    result = CreatePolicyVersionRule().evaluate(account)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(account)["findings"] == []

    # The same policy as a customer managed policy is a valid target.
    export["Policies"][0]["Arn"] = f"arn:aws:iam::{ACCOUNT}:policy/ReadOnlyAccess"
    export["UserDetailList"][0]["AttachedManagedPolicies"][0]["PolicyArn"] = (
        f"arn:aws:iam::{ACCOUNT}:policy/ReadOnlyAccess"
    )
    customer_snapshot, _ = convert_authorization_details(export, name="customer-managed")
    customer_result = CreatePolicyVersionRule().evaluate(parse_snapshot(customer_snapshot))
    assert [(e.src, e.dst) for e in customer_result.edges] == [
        ("user:bob", "admin-equivalent")
    ]


def test_is_truncated_input_is_rejected():
    with pytest.raises(AuthorizationDetailsError, match="IsTruncated=true"):
        convert_authorization_details(
            {
                "IsTruncated": True,
                "UserDetailList": [],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
            },
            name="truncated",
            account_id=ACCOUNT,
        )


def test_paginated_export_pages_are_merged_and_optional_keys_are_handled():
    snapshot = json.loads(
        (CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json").read_text(encoding="utf-8")
    )
    full_export = convert_snapshot(snapshot)
    page1 = {
        "IsTruncated": True,
        "Marker": "next",
        "UserDetailList": full_export["UserDetailList"],
        "GroupDetailList": [],
    }
    page2 = {
        "IsTruncated": False,
        "RoleDetailList": full_export["RoleDetailList"],
        "Policies": full_export.get("Policies", []),
    }
    merged, warnings = convert_authorization_details([page1, page2], name="paginated")
    single, _ = convert_authorization_details(full_export, name="paginated")
    assert merged == single
    assert any("login profile" in warning for warning in warnings)

    empty, empty_warnings = convert_authorization_details(
        [{"UserDetailList": []}, {"GroupDetailList": [], "Policies": None}],
        name="empty",
        account_id=ACCOUNT,
    )
    assert empty["users"] == {}
    assert empty["groups"] == {}
    assert empty["roles"] == {}
    assert empty["managed_policies"] == {}
    assert empty["instance_profiles"] == {}
    assert empty_warnings
    parse_snapshot(empty)


def test_paginated_export_rejects_incomplete_or_malformed_pages():
    good_page = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
    }
    with pytest.raises(AuthorizationDetailsError, match="truncated"):
        convert_authorization_details(
            [{"IsTruncated": True, **good_page}], name="truncated", account_id=ACCOUNT
        )
    with pytest.raises(AuthorizationDetailsError, match="truncated"):
        convert_authorization_details(
            [
                {"IsTruncated": True, **good_page},
                {"IsTruncated": True, **good_page},
            ],
            name="truncated",
            account_id=ACCOUNT,
        )
    with pytest.raises(AuthorizationDetailsError, match="only JSON objects"):
        convert_authorization_details(["not-an-object"], name="bad", account_id=ACCOUNT)
    with pytest.raises(AuthorizationDetailsError, match="page 0"):
        convert_authorization_details(
            [{"UserDetailList": "nope"}], name="bad", account_id=ACCOUNT
        )


def test_account_id_detection_and_errors():
    base = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    with pytest.raises(AuthorizationDetailsError, match="could not determine account ID"):
        convert_authorization_details(base, name="x")
    with pytest.raises(AuthorizationDetailsError, match="12-digit"):
        convert_authorization_details(base, name="x", account_id="123")
    snapshot, _ = convert_authorization_details(base, name="x", account_id=ACCOUNT)
    assert snapshot["account_id"] == ACCOUNT
    assert snapshot["instance_profiles"] == {}

    multi = {
        **base,
        "UserDetailList": [
            {"UserName": "a", "Arn": f"arn:aws:iam::{ACCOUNT}:user/a"},
            {"UserName": "b", "Arn": f"arn:aws:iam::{OTHER_ACCOUNT}:user/b"},
        ],
    }
    with pytest.raises(AuthorizationDetailsError, match="multiple account IDs"):
        convert_authorization_details(multi, name="x")
    snapshot, warnings = convert_authorization_details(
        multi, name="x", account_id=ACCOUNT
    )
    assert any("different from account_id" in warning for warning in warnings)
    assert snapshot["account_id"] == ACCOUNT


def test_instance_profile_mapping_handles_multiple_roles_and_ignores_mismatch():
    data = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [
            {
                "RoleName": "role-a",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/role-a",
                "InstanceProfileList": [
                    {
                        "InstanceProfileName": "profile-a",
                        "Roles": [
                            {"RoleName": "role-a", "Arn": f"arn:aws:iam::{ACCOUNT}:role/role-a"}
                        ],
                    },
                    {
                        "InstanceProfileName": "profile-b",
                        "Roles": [
                            {"RoleName": "role-b", "Arn": f"arn:aws:iam::{ACCOUNT}:role/role-b"}
                        ],
                    },
                ],
            },
            {
                "RoleName": "role-b",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/role-b",
                "InstanceProfileList": [
                    {
                        "InstanceProfileName": "profile-b",
                        "Roles": [
                            {"RoleName": "role-b", "Arn": f"arn:aws:iam::{ACCOUNT}:role/role-b"}
                        ],
                    }
                ],
            },
        ],
        "Policies": [],
    }
    snapshot, warnings = convert_authorization_details(data, name="profiles")
    assert snapshot["instance_profiles"] == {"profile-a": "role-a", "profile-b": "role-b"}
    assert not any("duplicate mapping" in warning for warning in warnings)
    parse_snapshot(snapshot)


def test_role_with_empty_trust_document_is_imported_without_trust_policy():
    data = {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [
            {
                "RoleName": "no-trust",
                "Arn": f"arn:aws:iam::{ACCOUNT}:role/no-trust",
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": []},
            }
        ],
        "Policies": [],
    }
    snapshot, _ = convert_authorization_details(data, name="empty-trust", account_id=ACCOUNT)
    assert "trust_policy" not in snapshot["roles"]["no-trust"]
    parse_snapshot(snapshot)


def test_invalid_structure_is_rejected():
    with pytest.raises(AuthorizationDetailsError, match="JSON object"):
        convert_authorization_details([], name="x")
    with pytest.raises(AuthorizationDetailsError, match="list of objects"):
        convert_authorization_details(
            {"UserDetailList": "nope"}, name="x", account_id=ACCOUNT
        )
    with pytest.raises(AuthorizationDetailsError, match="DefaultVersionId|default policy version"):
        convert_authorization_details(
            {
                "Policies": [
                    {
                        "PolicyName": "P",
                        "Arn": f"arn:aws:iam::{ACCOUNT}:policy/P",
                        "PolicyVersionList": [
                            {"VersionId": "v1", "Document": S3_DOC},
                            {"VersionId": "v2", "Document": S3_DOC},
                        ],
                    }
                ]
            },
            name="x",
        )


def test_round_trip_all_non_function_non_login_profile_corpus_scenarios():
    checked = 0
    for scenario_path in sorted(CORPUS_DIR.glob("*/scenario.json")):
        snapshot = json.loads(scenario_path.read_text(encoding="utf-8"))
        if snapshot.get("functions"):
            continue
        if any(
            isinstance(user_def, dict) and user_def.get("login_profile") is True
            for user_def in (snapshot.get("users") or {}).values()
        ):
            continue
        # IAM authorization details always carry instance profile information;
        # a legacy hand-written snapshot without the key assumes a profile exists
        # for EC2 chains, which strict imported snapshots cannot encode.
        if "instance_profiles" not in snapshot and any(
            "ec2.amazonaws.com" in json.dumps(role_def.get("trust_policy", {}))
            for role_def in (snapshot.get("roles") or {}).values()
            if isinstance(role_def, dict)
        ):
            continue
        auth_details = convert_snapshot(snapshot)
        imported, warnings = convert_authorization_details(
            auth_details,
            name=snapshot["name"],
            region=snapshot["region"],
            account_id=snapshot["account_id"],
        )
        original_report = analyze_account(parse_snapshot(snapshot))
        imported_report = analyze_account(parse_snapshot(imported))

        def _shape(report):
            return sorted(
                (item["source"], item["target"], item["rule"]) for item in report["findings"]
            )

        assert _shape(imported_report) == _shape(original_report), scenario_path.name
        assert sorted(
            (item["source"], item["target"], item["rule"]) for item in imported_report["unconfirmed"]
        ) == sorted(
            (item["source"], item["target"], item["rule"]) for item in original_report["unconfirmed"]
        ), scenario_path.name
        assert warnings is not None
        checked += 1
    assert checked > 90


def test_cli_import_writes_snapshot_and_stdout(tmp_path, capsys):
    snapshot = json.loads(
        (CORPUS_DIR / "001-passrole-lambda-admin" / "scenario.json").read_text(encoding="utf-8")
    )
    export_path = tmp_path / "export.json"
    export_path.write_text(json.dumps(convert_snapshot(snapshot)), encoding="utf-8")
    out_path = tmp_path / "snapshot.json"

    code = main(
        [
            "import",
            str(export_path),
            "-o",
            str(out_path),
            "--name",
            "from-export",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "warning:" in captured.err
    assert captured.out == ""
    imported_snapshot = json.loads(out_path.read_text(encoding="utf-8"))
    assert imported_snapshot["name"] == "from-export"
    report = analyze_account(parse_snapshot(imported_snapshot))
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "role:lambda-admin", "PE-PASSROLE-LAMBDA")
    ]

    code = main(["convert", str(export_path), "--name", "stdout-snapshot"])
    captured = capsys.readouterr()
    assert code == 0
    printed = json.loads(captured.out)
    assert printed["schema"] == SNAPSHOT_SCHEMA
    assert printed["name"] == "stdout-snapshot"


def test_cli_import_errors(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert main(["import", str(bad)]) == 1
    assert "error:" in capsys.readouterr().err

    invalid_structure = tmp_path / "invalid.json"
    invalid_structure.write_text(json.dumps({"UserDetailList": "nope"}), encoding="utf-8")
    assert main(["import", str(invalid_structure)]) == 1
    assert "error:" in capsys.readouterr().err

    missing = tmp_path / "missing.json"
    assert main(["import", str(missing)]) == 1
    assert "error:" in capsys.readouterr().err
