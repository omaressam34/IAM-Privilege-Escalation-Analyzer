"""Convert an iam-pe snapshot into AWS IAM account authorization details JSON.

Both Cloudsplaining (`cloudsplaining scan --input-file ...`) and Principal
Mapper (`principalmapper.graphing.gathering.get_nodes_groups_and_policies`)
consume the JSON shape returned by ``aws iam get-account-authorization-details``.
This module converts an offline ``iam-pe.snapshot/v1`` document into that shape
so the benchmark can feed the same account data to each tool.

Conversions that are not part of the snapshot schema:

- Inline permission boundaries (``boundary`` on a user/role) are represented as
  customer-managed policies named ``iam-pe-boundary-<kind>-<name>`` and
  referenced through ``PermissionsBoundary``.
- Account-generated identifiers (``UserId``, ``RoleId``, ``GroupId``,
  ``PolicyId``) and dates are deterministic placeholders derived from the ARN.
- Lambda functions are not part of IAM authorization details; use
  :func:`lambda_function_list` for PMapper's offline Lambda edge checker.

Stdlib only; no AWS credentials or API calls.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

CREATED = "2026-01-01T00:00:00Z"

KIND_PREFIX = {
    "user": "AIDA",
    "group": "AGPA",
    "role": "AROA",
    "policy": "ANPA",
    "instance_profile": "AIPA",
}


def _synthetic_id(kind: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest().upper()
    return KIND_PREFIX[kind] + digest[:17]


def _policy_ref(account_id: str, name: str) -> dict[str, str]:
    return {"PolicyName": name, "PolicyArn": f"arn:aws:iam::{account_id}:policy/{name}"}


def _boundary_name(kind: str, name: str) -> str:
    return f"iam-pe-boundary-{kind}-{name}"


def _policy_history(name: str, definition: Any) -> tuple[str, dict[str, Any]]:
    """Return ``(default_version, {version_id: document})`` for a policy entry."""
    if isinstance(definition, dict) and ("versions" in definition or "default_version" in definition):
        versions = definition.get("versions")
        default_version = definition.get("default_version")
        if not isinstance(versions, dict) or not versions:
            raise ValueError(f"managed policy {name!r}: 'versions' must be a non-empty object")
        if not isinstance(default_version, str) or default_version not in versions:
            raise ValueError(
                f"managed policy {name!r}: 'default_version' must name a version in 'versions'"
            )
        return default_version, versions
    return "v1", {"v1": definition}


def _managed_policy_entry(
    account_id: str,
    name: str,
    versions: dict[str, Any],
    default_version: str,
    *,
    attachment_count: int = 0,
    boundary_usage: int = 0,
) -> dict[str, Any]:
    arn = f"arn:aws:iam::{account_id}:policy/{name}"
    return {
        "PolicyName": name,
        "PolicyId": _synthetic_id("policy", arn),
        "Arn": arn,
        "Path": "/",
        "DefaultVersionId": default_version,
        "AttachmentCount": attachment_count,
        "PermissionsBoundaryUsageCount": boundary_usage,
        "IsAttachable": True,
        "CreateDate": CREATED,
        "UpdateDate": CREATED,
        "PolicyVersionList": [
            {
                "Document": versions[version_id],
                "VersionId": version_id,
                "IsDefaultVersion": version_id == default_version,
                "CreateDate": CREATED,
            }
            for version_id in sorted(versions)
        ],
    }


def _inline_list(policies: dict[str, Any] | None) -> list[dict[str, Any]]:
    return [
        {"PolicyName": name, "PolicyDocument": doc}
        for name, doc in sorted((policies or {}).items())
    ]


def _boundary_ref(
    account_id: str, kind: str, name: str, boundary: Any
) -> dict[str, str] | None:
    if not isinstance(boundary, dict):
        return None
    return {
        "PermissionsBoundaryType": "Policy",
        "PermissionsBoundaryArn": f"arn:aws:iam::{account_id}:policy/{_boundary_name(kind, name)}",
    }


def convert_snapshot(snapshot: dict[str, Any]) -> dict[str, Any]:
    """Return an IAM account authorization details document for *snapshot*."""
    account_id = snapshot["account_id"]
    users = snapshot.get("users") or {}
    groups = snapshot.get("groups") or {}
    roles = snapshot.get("roles") or {}
    managed = snapshot.get("managed_policies") or {}

    policies: list[dict[str, Any]] = []
    attachment_counts: dict[str, int] = {name: 0 for name in managed}

    for collection in (users, groups, roles):
        for entry in collection.values():
            for name in entry.get("managed_policies") or []:
                if name in attachment_counts:
                    attachment_counts[name] += 1

    user_details: list[dict[str, Any]] = []
    for user_name in sorted(users):
        definition = users[user_name]
        arn = f"arn:aws:iam::{account_id}:user/{user_name}"
        entry: dict[str, Any] = {
            "Path": "/",
            "UserName": user_name,
            "UserId": _synthetic_id("user", arn),
            "Arn": arn,
            "CreateDate": CREATED,
            "UserPolicyList": _inline_list(definition.get("inline_policies")),
            "GroupList": sorted(definition.get("groups") or []),
            "AttachedManagedPolicies": [
                _policy_ref(account_id, name)
                for name in sorted(definition.get("managed_policies") or [])
            ],
            "Tags": [],
        }
        boundary = _boundary_ref(account_id, "user", user_name, definition.get("boundary"))
        if boundary is not None:
            entry["PermissionsBoundary"] = boundary
            policies.append(
                _managed_policy_entry(
                    account_id,
                    _boundary_name("user", user_name),
                    {"v1": definition["boundary"]},
                    "v1",
                    boundary_usage=1,
                )
            )
        user_details.append(entry)

    group_details: list[dict[str, Any]] = []
    for group_name in sorted(groups):
        definition = groups[group_name]
        arn = f"arn:aws:iam::{account_id}:group/{group_name}"
        group_details.append(
            {
                "Path": "/",
                "GroupName": group_name,
                "GroupId": _synthetic_id("group", arn),
                "Arn": arn,
                "CreateDate": CREATED,
                "GroupPolicyList": _inline_list(definition.get("inline_policies")),
                "AttachedManagedPolicies": [
                    _policy_ref(account_id, name)
                    for name in sorted(definition.get("managed_policies") or [])
                ],
            }
        )

    instance_profiles = snapshot.get("instance_profiles") or {}

    def _profiles_for_role(role_name: str, role_arn: str) -> list[dict[str, Any]]:
        profiles: list[dict[str, Any]] = []
        for profile_name in sorted(instance_profiles):
            profile_def = instance_profiles[profile_name]
            if isinstance(profile_def, dict):
                profile_role = profile_def.get("role")
            else:
                profile_role = profile_def
            if profile_role != role_name:
                continue
            profile_arn = f"arn:aws:iam::{account_id}:instance-profile/{profile_name}"
            profiles.append(
                {
                    "Path": "/",
                    "InstanceProfileName": profile_name,
                    "InstanceProfileId": _synthetic_id("instance_profile", profile_arn),
                    "Arn": profile_arn,
                    "CreateDate": CREATED,
                    "Roles": [
                        {
                            "Path": "/",
                            "RoleName": role_name,
                            "RoleId": _synthetic_id("role", role_arn),
                            "Arn": role_arn,
                            "CreateDate": CREATED,
                        }
                    ],
                }
            )
        return profiles

    role_details: list[dict[str, Any]] = []
    for role_name in sorted(roles):
        definition = roles[role_name]
        arn = f"arn:aws:iam::{account_id}:role/{role_name}"
        entry = {
            "Path": "/",
            "RoleName": role_name,
            "RoleId": _synthetic_id("role", arn),
            "Arn": arn,
            "CreateDate": CREATED,
            # A snapshot role without a trust_policy has no trust document;
            # real authorization details always carry an AssumeRolePolicyDocument,
            # and PMapper rejects a role whose document is null or absent.
            "AssumeRolePolicyDocument": definition.get("trust_policy")
            or {"Version": "2012-10-17", "Statement": []},
            "InstanceProfileList": _profiles_for_role(role_name, arn),
            "RolePolicyList": _inline_list(definition.get("inline_policies")),
            "AttachedManagedPolicies": [
                _policy_ref(account_id, name)
                for name in sorted(definition.get("managed_policies") or [])
            ],
            "Tags": [],
        }
        boundary = _boundary_ref(account_id, "role", role_name, definition.get("boundary"))
        if boundary is not None:
            entry["PermissionsBoundary"] = boundary
            policies.append(
                _managed_policy_entry(
                    account_id,
                    _boundary_name("role", role_name),
                    {"v1": definition["boundary"]},
                    "v1",
                    boundary_usage=1,
                )
            )
        role_details.append(entry)

    for name in sorted(managed):
        default_version, versions = _policy_history(name, managed[name])
        policies.append(
            _managed_policy_entry(
                account_id,
                name,
                versions,
                default_version,
                attachment_count=attachment_counts.get(name, 0),
            )
        )

    return {
        "UserDetailList": user_details,
        "GroupDetailList": group_details,
        "RoleDetailList": role_details,
        "Policies": policies,
    }


def lambda_function_list(snapshot: dict[str, Any]) -> list[dict[str, Any]]:
    """Return a ``lambda:ListFunctions``-shaped list for the snapshot functions."""
    account_id = snapshot["account_id"]
    region = snapshot["region"]
    functions = snapshot.get("functions") or {}
    result: list[dict[str, Any]] = []
    for name in sorted(functions):
        role_name = functions[name]["role"]
        result.append(
            {
                "FunctionName": name,
                "FunctionArn": f"arn:aws:lambda:{region}:{account_id}:function:{name}",
                "Role": f"arn:aws:iam::{account_id}:role/{role_name}",
            }
        )
    return result


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", help="path to an iam-pe scenario.json")
    parser.add_argument("output", help="path to write the authorization details JSON")
    args = parser.parse_args()
    with open(args.snapshot, encoding="utf-8") as handle:
        snapshot = json.load(handle)
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(convert_snapshot(snapshot), handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
