import json
from pathlib import Path

from benchmark.convert import convert_snapshot, lambda_function_list
from benchmark.run import _extract_privilege_escalation


def _snapshot(**overrides):
    data = {
        "schema": "iam-pe.snapshot/v1",
        "name": "bench",
        "account_id": "111122223333",
        "region": "us-east-1",
        "users": {},
        "groups": {},
        "roles": {},
        "managed_policies": {},
        "functions": {},
    }
    data.update(overrides)
    return data


def _policy(action="s3:GetObject"):
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
    }


def test_convert_snapshot_shapes_users_groups_roles_and_policies():
    admin_policy = _policy("*")
    snapshot = _snapshot(
        users={
            "alice": {
                "inline_policies": {"own": _policy("iam:CreateAccessKey")},
                "managed_policies": ["AdministratorAccess"],
                "groups": ["admins"],
            }
        },
        groups={
            "admins": {
                "inline_policies": {"group-inline": _policy("iam:AddUserToGroup")},
                "managed_policies": ["AdministratorAccess"],
            }
        },
        roles={
            "lambda-admin": {
                "trust_policy": _policy("sts:AssumeRole"),
                "inline_policies": {"admin-full": admin_policy},
                "managed_policies": [],
            }
        },
        managed_policies={"AdministratorAccess": admin_policy},
    )

    auth = convert_snapshot(snapshot)

    assert list(auth) == ["UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"]
    assert [user["UserName"] for user in auth["UserDetailList"]] == ["alice"]
    user = auth["UserDetailList"][0]
    assert user["Arn"] == "arn:aws:iam::111122223333:user/alice"
    assert user["UserId"].startswith("AIDA")
    assert user["GroupList"] == ["admins"]
    assert user["UserPolicyList"] == [
        {"PolicyName": "own", "PolicyDocument": _policy("iam:CreateAccessKey")}
    ]
    assert user["AttachedManagedPolicies"] == [
        {
            "PolicyName": "AdministratorAccess",
            "PolicyArn": "arn:aws:iam::111122223333:policy/AdministratorAccess",
        }
    ]
    assert "PermissionsBoundary" not in user

    group = auth["GroupDetailList"][0]
    assert group["GroupName"] == "admins"
    assert group["Arn"] == "arn:aws:iam::111122223333:group/admins"
    assert group["GroupId"].startswith("AGPA")
    assert group["GroupPolicyList"] == [
        {"PolicyName": "group-inline", "PolicyDocument": _policy("iam:AddUserToGroup")}
    ]

    role = auth["RoleDetailList"][0]
    assert role["RoleName"] == "lambda-admin"
    assert role["RoleId"].startswith("AROA")
    assert role["RolePolicyList"] == [{"PolicyName": "admin-full", "PolicyDocument": admin_policy}]
    assert role["InstanceProfileList"] == []
    assert "AssumeRolePolicyDocument" in role

    managed = auth["Policies"][0]
    assert managed["PolicyName"] == "AdministratorAccess"
    assert managed["Arn"] == "arn:aws:iam::111122223333:policy/AdministratorAccess"
    assert managed["PolicyId"].startswith("ANPA")
    assert managed["AttachmentCount"] == 2
    assert managed["DefaultVersionId"] == "v1"
    assert managed["PolicyVersionList"][0]["Document"] == admin_policy
    assert managed["PolicyVersionList"][0]["IsDefaultVersion"] is True

    # Deterministic identifiers across conversions.
    assert convert_snapshot(snapshot) == auth


def test_convert_boundary_becomes_synthetic_managed_policy():
    boundary = _policy("s3:GetObject")
    snapshot = _snapshot(
        users={
            "grace": {
                "inline_policies": {"p": _policy("iam:CreateAccessKey")},
                "managed_policies": [],
                "groups": [],
                "boundary": boundary,
            }
        }
    )

    auth = convert_snapshot(snapshot)

    user = auth["UserDetailList"][0]
    assert user["PermissionsBoundary"] == {
        "PermissionsBoundaryType": "Policy",
        "PermissionsBoundaryArn": "arn:aws:iam::111122223333:policy/iam-pe-boundary-user-grace",
    }
    boundary_policies = [
        policy
        for policy in auth["Policies"]
        if policy["PolicyName"] == "iam-pe-boundary-user-grace"
    ]
    assert len(boundary_policies) == 1
    assert boundary_policies[0]["PolicyVersionList"][0]["Document"] == boundary
    assert boundary_policies[0]["AttachmentCount"] == 0
    assert boundary_policies[0]["PermissionsBoundaryUsageCount"] == 1


def test_convert_versioned_managed_policy_emits_all_versions_and_default():
    v1 = _policy("s3:GetObject")
    v2 = _policy("*")
    snapshot = _snapshot(
        managed_policies={
            "dev-policy": {
                "default_version": "v2",
                "versions": {"v1": v1, "v2": v2},
            }
        }
    )

    auth = convert_snapshot(snapshot)

    policy = auth["Policies"][0]
    assert policy["PolicyName"] == "dev-policy"
    assert policy["DefaultVersionId"] == "v2"
    assert [(version["VersionId"], version["IsDefaultVersion"]) for version in policy["PolicyVersionList"]] == [
        ("v1", False),
        ("v2", True),
    ]
    assert policy["PolicyVersionList"][0]["Document"] == v1
    assert policy["PolicyVersionList"][1]["Document"] == v2


def test_convert_rejects_malformed_versioned_managed_policy():
    snapshot = _snapshot(
        managed_policies={"dev-policy": {"default_version": "v9", "versions": {"v1": _policy()}}}
    )
    try:
        convert_snapshot(snapshot)
    except ValueError as exc:
        assert "default_version" in str(exc)
    else:  # pragma: no cover - defensive assertion
        raise AssertionError("expected ValueError for malformed version wrapper")


def test_convert_role_without_trust_policy_gets_empty_trust_document():
    snapshot = _snapshot(
        roles={
            "ops-role": {
                "inline_policies": {"admin-full": _policy("*")},
                "managed_policies": [],
            }
        }
    )

    auth = convert_snapshot(snapshot)

    role = auth["RoleDetailList"][0]
    assert role["AssumeRolePolicyDocument"] == {"Version": "2012-10-17", "Statement": []}


def test_convert_emits_instance_profiles_per_role():
    snapshot = _snapshot(
        roles={
            "ec2-admin": {
                "trust_policy": _policy("sts:AssumeRole"),
                "inline_policies": {"admin-full": _policy("*")},
                "managed_policies": [],
            }
        },
        instance_profiles={"ec2-admin-profile": "ec2-admin"},
    )

    auth = convert_snapshot(snapshot)

    role = auth["RoleDetailList"][0]
    profiles = role["InstanceProfileList"]
    assert [profile["InstanceProfileName"] for profile in profiles] == ["ec2-admin-profile"]
    assert profiles[0]["InstanceProfileId"].startswith("AIPA")
    assert profiles[0]["Roles"][0]["RoleName"] == "ec2-admin"


def test_convert_handles_missing_optional_sections():
    snapshot = {
        "schema": "iam-pe.snapshot/v1",
        "name": "minimal",
        "account_id": "111122223333",
        "region": "us-east-1",
    }
    auth = convert_snapshot(snapshot)
    assert auth == {
        "UserDetailList": [],
        "GroupDetailList": [],
        "RoleDetailList": [],
        "Policies": [],
    }
    assert lambda_function_list(snapshot) == []


def test_lambda_function_list_is_sorted_and_maps_roles_to_arns():
    snapshot = _snapshot(
        functions={
            "zeta": {"role": "lambda-admin"},
            "alpha": {"role": "lambda-readonly"},
        }
    )
    assert lambda_function_list(snapshot) == [
        {
            "FunctionName": "alpha",
            "FunctionArn": "arn:aws:lambda:us-east-1:111122223333:function:alpha",
            "Role": "arn:aws:iam::111122223333:role/lambda-readonly",
        },
        {
            "FunctionName": "zeta",
            "FunctionArn": "arn:aws:lambda:us-east-1:111122223333:function:zeta",
            "Role": "arn:aws:iam::111122223333:role/lambda-admin",
        },
    ]


def test_extract_privilege_escalation_finds_nested_policy_blocks_once():
    findings = {
        "inline_policies": {
            "hash1": {
                "PolicyName": "admin-full",
                "PolicyId": "hash1",
                "AttachedTo": {"users": ["admin-user"]},
                "PrivilegeEscalation": {
                    "severity": "high",
                    "findings": [{"type": "CreateAccessKey", "actions": ["iam:createaccesskey"]}],
                },
                "DataExfiltration": {"findings": []},
            },
            "hash2": {
                "PolicyName": "reader",
                "PolicyId": "hash2",
                "PrivilegeEscalation": {"findings": []},
            },
        },
        "customer_managed_policies": {
            "ANPA1": {
                "PolicyName": "developer",
                "PolicyId": "ANPA1",
                "AttachedTo": {"users": ["bob"]},
                "PrivilegeEscalation": {
                    "findings": [{"type": "CreateNewPolicyVersion", "actions": ["iam:createpolicyversion"]}]
                },
            }
        },
    }

    extracted = _extract_privilege_escalation(findings)

    assert [entry["PolicyName"] for entry in extracted] == ["admin-full", "developer"]
    assert extracted[0]["AttachedTo"] == {"users": ["admin-user"]}
    assert extracted[0]["PrivilegeEscalation"]["findings"][0]["type"] == "CreateAccessKey"
    assert _extract_privilege_escalation({"inline_policies": {}}) == []


def test_benchmark_converter_is_importable_as_cli_module(tmp_path):
    snapshot = _snapshot(
        users={
            "alice": {
                "inline_policies": {"p": _policy("iam:CreateAccessKey")},
                "managed_policies": [],
                "groups": [],
            }
        }
    )
    path = tmp_path / "scenario.json"
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    out = tmp_path / "out.json"
    from benchmark.convert import main as convert_main
    import sys

    argv = sys.argv
    sys.argv = ["convert.py", str(path), str(out)]
    try:
        convert_main()
    finally:
        sys.argv = argv
    auth = json.loads(out.read_text(encoding="utf-8"))
    assert auth["UserDetailList"][0]["UserName"] == "alice"
    assert Path(out).exists()
