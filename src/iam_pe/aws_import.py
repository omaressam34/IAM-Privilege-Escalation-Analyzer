"""Convert AWS ``iam get-account-authorization-details`` JSON into a snapshot.

The converter is offline and stdlib-only: it takes the JSON returned by
``aws iam get-account-authorization-details`` and produces an
``iam-pe.snapshot/v1`` document that :func:`iam_pe.loader.load_snapshot` can
load.

What is mapped:

- ``UserDetailList`` -> ``users`` (inline policies, attached managed policies,
  group memberships, ``PermissionsBoundary`` as an inline boundary document);
- ``GroupDetailList`` -> ``groups`` (inline and attached managed policies);
- ``RoleDetailList`` -> ``roles`` (``AssumeRolePolicyDocument`` as
  ``trust_policy``, inline and attached managed policies, boundary);
- ``Policies`` -> ``managed_policies`` (version history and the real policy ARN,
  including AWS managed policies);
- instance profiles from each role's ``InstanceProfileList`` ->
  ``instance_profiles`` (always present, so PE-PASSROLE-EC2 applies strict
  instance-profile checks);
- account ID from the exported ARNs (or ``account_id``), region from the caller
  (IAM authorization details are global); policy documents may be objects or
  JSON strings (including URL-encoded strings).

What is not available in the export and is therefore warned about:

- login profiles (``login_profile`` defaults to false for every user);
- Lambda functions (``functions`` is empty);
- access keys, tags and secrets are not part of snapshot analysis anyway.

Missing attachments or boundaries referenced by ARN but absent from
``Policies`` are skipped with a warning instead of failing. A user that belongs
to a group missing from ``GroupDetailList`` gets an empty stub group plus a
warning.

The input may also be a JSON list of paginated ``get-account-authorization-details``
responses; the pages are merged in order before conversion. Missing optional
list keys and empty lists are treated as empty. A truncated export
(``IsTruncated: true`` on a single object, or on the last page of a list) is
rejected with a clear error rather than silently analyzed as complete.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import unquote

from .loader import SNAPSHOT_SCHEMA

_ACCOUNT_RE = re.compile(r"^arn:aws(?:-[a-z0-9-]+)?:iam::(\d{12}):")


class AuthorizationDetailsError(ValueError):
    """Raised when the AWS authorization-details document cannot be converted."""


def _parse_document(value: Any, where: str) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            try:
                parsed = json.loads(unquote(text))
            except json.JSONDecodeError as exc:
                raise AuthorizationDetailsError(f"{where}: invalid JSON policy document: {exc}") from exc
        if isinstance(parsed, dict):
            return parsed
    raise AuthorizationDetailsError(f"{where}: policy document must be an object or JSON object string")


def _record_list(data: dict[str, Any], key: str) -> list[dict[str, Any]]:
    value = data.get(key) or []
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise AuthorizationDetailsError(f"'{key}' must be a list of objects")
    return value


_EXPORT_LISTS = ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies")


def _normalize_authorization_details(data: Any) -> dict[str, Any]:
    if isinstance(data, dict):
        if data.get("IsTruncated") is True:
            raise AuthorizationDetailsError(
                "authorization details export is truncated (IsTruncated=true); "
                "the export is incomplete and results may miss principals or policies; "
                "re-export without truncation or pass all pages as a JSON list"
            )
        return data
    if isinstance(data, list):
        if not data:
            raise AuthorizationDetailsError(
                "authorization details must be a JSON object or a non-empty list of export page objects"
            )
        if not all(isinstance(page, dict) for page in data):
            raise AuthorizationDetailsError(
                "authorization details list must contain only JSON objects"
            )
        if data[-1].get("IsTruncated") is True:
            raise AuthorizationDetailsError(
                "paginated authorization details export is truncated: "
                "the last page has IsTruncated=true; fetch and include the remaining page(s)"
            )
        merged: dict[str, Any] = {key: [] for key in _EXPORT_LISTS}
        for index, page in enumerate(data):
            for key in _EXPORT_LISTS:
                value = page.get(key)
                if value is None:
                    continue
                if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
                    raise AuthorizationDetailsError(
                        f"page {index}: '{key}' must be a list of objects"
                    )
                merged[key].extend(value)
        return merged
    raise AuthorizationDetailsError("authorization details must be a JSON object")


def _non_empty_str(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise AuthorizationDetailsError(f"{where}: expected a non-empty string")
    return value


def _policy_versions(entry: dict[str, Any], where: str, warnings: list[str]) -> tuple[str, dict[str, Any]]:
    versions_raw = entry.get("PolicyVersionList") or []
    if not isinstance(versions_raw, list) or not versions_raw:
        raise AuthorizationDetailsError(f"{where}: 'PolicyVersionList' must be a non-empty list")
    versions: dict[str, Any] = {}
    marked_default: str | None = None
    for index, version in enumerate(versions_raw):
        if not isinstance(version, dict):
            raise AuthorizationDetailsError(f"{where}.PolicyVersionList[{index}] must be an object")
        version_id = _non_empty_str(
            version.get("VersionId"), f"{where}.PolicyVersionList[{index}].VersionId"
        )
        document = _parse_document(
            version.get("Document"), f"{where}.PolicyVersionList[{index}].Document"
        )
        versions[version_id] = document
        if version.get("IsDefaultVersion") is True:
            marked_default = version_id
    default_version = entry.get("DefaultVersionId")
    if default_version is None:
        default_version = marked_default
    if not isinstance(default_version, str) or default_version not in versions:
        if len(versions) == 1:
            default_version = next(iter(versions))
        else:
            raise AuthorizationDetailsError(
                f"{where}: cannot determine default policy version "
                f"(DefaultVersionId={default_version!r})"
            )
    if marked_default is not None and marked_default != default_version:
        warnings.append(
            f"{where}: DefaultVersionId {default_version!r} differs from IsDefaultVersion "
            f"{marked_default!r}; using {default_version!r}"
        )
    return default_version, versions


def _inline_policies(entry: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    raw = entry.get(key) or []
    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise AuthorizationDetailsError(f"{where}: '{key}' must be a list of objects")
    policies: dict[str, Any] = {}
    for index, item in enumerate(raw):
        name = _non_empty_str(item.get("PolicyName"), f"{where}.{key}[{index}].PolicyName")
        policies[name] = _parse_document(
            item.get("PolicyDocument"), f"{where}.{key}[{index}].PolicyDocument"
        )
    return dict(sorted(policies.items()))


def _attached_policy_names(
    entry: dict[str, Any],
    key: str,
    where: str,
    arn_to_name: dict[str, str],
    warnings: list[str],
) -> list[str]:
    raw = entry.get(key) or []
    if not isinstance(raw, list) or not all(isinstance(item, dict) for item in raw):
        raise AuthorizationDetailsError(f"{where}: '{key}' must be a list of objects")
    names: list[str] = []
    for index, item in enumerate(raw):
        arn = _non_empty_str(item.get("PolicyArn"), f"{where}.{key}[{index}].PolicyArn")
        name = arn_to_name.get(arn)
        if name is None:
            warnings.append(
                f"{where}: attached managed policy {arn} is not present in 'Policies'; attachment skipped"
            )
            continue
        if name not in names:
            names.append(name)
    return sorted(names)


def _boundary_document(
    entry: dict[str, Any],
    where: str,
    policy_documents: dict[str, dict[str, Any]],
    warnings: list[str],
) -> dict[str, Any] | None:
    boundary = entry.get("PermissionsBoundary")
    if boundary is None:
        return None
    if not isinstance(boundary, dict):
        warnings.append(f"{where}: malformed PermissionsBoundary ignored")
        return None
    arn = boundary.get("PermissionsBoundaryArn")
    if not isinstance(arn, str) or not arn:
        warnings.append(f"{where}: PermissionsBoundary has no ARN; ignored")
        return None
    document = policy_documents.get(arn)
    if document is None:
        warnings.append(
            f"{where}: permissions boundary policy {arn} is not present in 'Policies'; boundary omitted"
        )
        return None
    return document


def _strings(value: Any, where: str, key: str) -> list[str]:
    raw = value.get(key) or []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise AuthorizationDetailsError(f"{where}: '{key}' must be a list of strings")
    return raw


def _detect_account_ids(
    users: list[dict[str, Any]],
    groups: list[dict[str, Any]],
    roles: list[dict[str, Any]],
    policies: list[dict[str, Any]],
) -> set[str]:
    found: set[str] = set()
    for entry in (*users, *groups, *roles):
        arn = entry.get("Arn")
        if isinstance(arn, str):
            match = _ACCOUNT_RE.match(arn)
            if match:
                found.add(match.group(1))
    for entry in policies:
        arn = entry.get("Arn")
        if isinstance(arn, str):
            match = _ACCOUNT_RE.match(arn)
            if match:
                found.add(match.group(1))
    return found


def convert_authorization_details(
    data: Any,
    *,
    name: str,
    region: str = "us-east-1",
    account_id: str | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Convert an AWS authorization-details document into a snapshot.

    Returns ``(snapshot, warnings)``. Raises :class:`AuthorizationDetailsError`
    when required structure is missing, the export is truncated, or the input
    cannot be interpreted. A list of paginated export pages is merged before
    conversion.
    """
    data = _normalize_authorization_details(data)
    if not isinstance(name, str) or not name:
        raise AuthorizationDetailsError("'name' must be a non-empty string")
    if not isinstance(region, str) or not region:
        raise AuthorizationDetailsError("'region' must be a non-empty string")

    warnings: list[str] = []
    users_raw = _record_list(data, "UserDetailList")
    groups_raw = _record_list(data, "GroupDetailList")
    roles_raw = _record_list(data, "RoleDetailList")
    policies_raw = _record_list(data, "Policies")

    detected_accounts = _detect_account_ids(users_raw, groups_raw, roles_raw, policies_raw)
    if account_id is None:
        if len(detected_accounts) == 1:
            account_id = next(iter(detected_accounts))
        elif not detected_accounts:
            raise AuthorizationDetailsError(
                "could not determine account ID from ARNs; pass --account-id"
            )
        else:
            raise AuthorizationDetailsError(
                "multiple account IDs found in input "
                f"({', '.join(sorted(detected_accounts))}); export one account at a time or pass --account-id"
            )
    else:
        if not re.fullmatch(r"\d{12}", account_id):
            raise AuthorizationDetailsError("'account_id' must be a 12-digit AWS account ID")
        others = sorted(detected_accounts - {account_id})
        if others:
            warnings.append(
                f"input ARNs include account(s) {', '.join(others)} different from account_id {account_id}"
            )

    # Managed policies and their ARN -> snapshot-name mapping.
    policies_by_arn: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(policies_raw):
        where = f"Policies[{index}]"
        arn = _non_empty_str(entry.get("Arn"), f"{where}.Arn")
        policy_name = _non_empty_str(entry.get("PolicyName"), f"{where}.PolicyName")
        if arn in policies_by_arn:
            warnings.append(f"{where}: duplicate policy ARN {arn} ignored")
            continue
        default_version, versions = _policy_versions(entry, where, warnings)
        policies_by_arn[arn] = {
            "policy_name": policy_name,
            "default_version": default_version,
            "versions": versions,
        }

    arn_to_snapshot_name: dict[str, str] = {}
    used_names: set[str] = set()
    managed_policies: dict[str, Any] = {}
    policy_documents: dict[str, dict[str, Any]] = {}
    sorted_policies = sorted(
        policies_by_arn.items(), key=lambda item: (item[1]["policy_name"], item[0])
    )
    for arn, record in sorted_policies:
        base = record["policy_name"]
        snapshot_name = base
        suffix = 2
        while snapshot_name in used_names:
            snapshot_name = f"{base}#{suffix}"
            suffix += 1
        used_names.add(snapshot_name)
        arn_to_snapshot_name[arn] = snapshot_name
        versions = record["versions"]
        default_version = record["default_version"]
        managed_policies[snapshot_name] = {
            "arn": arn,
            "default_version": default_version,
            "versions": versions,
        }
        policy_documents[arn] = versions[default_version]
    managed_policies = dict(sorted(managed_policies.items()))

    # Groups first so user group references can be validated.
    groups: dict[str, Any] = {}
    for index, entry in enumerate(sorted(groups_raw, key=lambda item: str(item.get("GroupName", "")))):
        where = f"GroupDetailList[{index}]"
        group_name = _non_empty_str(entry.get("GroupName"), f"{where}.GroupName")
        if group_name in groups:
            raise AuthorizationDetailsError(f"{where}: duplicate group name {group_name!r}")
        groups[group_name] = {
            "inline_policies": _inline_policies(entry, "GroupPolicyList", where),
            "managed_policies": _attached_policy_names(
                entry, "AttachedManagedPolicies", where, arn_to_snapshot_name, warnings
            ),
        }

    users: dict[str, Any] = {}
    for index, entry in enumerate(sorted(users_raw, key=lambda item: str(item.get("UserName", "")))):
        where = f"UserDetailList[{index}]"
        user_name = _non_empty_str(entry.get("UserName"), f"{where}.UserName")
        if user_name in users:
            raise AuthorizationDetailsError(f"{where}: duplicate user name {user_name!r}")
        group_names: list[str] = []
        for group_name in _strings(entry, where, "GroupList"):
            if group_name not in groups:
                warnings.append(
                    f"{where} ({user_name}): group {group_name!r} is not present in GroupDetailList; "
                    "created an empty group stub"
                )
                groups[group_name] = {"inline_policies": {}, "managed_policies": []}
            if group_name not in group_names:
                group_names.append(group_name)
        definition: dict[str, Any] = {
            "inline_policies": _inline_policies(entry, "UserPolicyList", where),
            "managed_policies": _attached_policy_names(
                entry, "AttachedManagedPolicies", where, arn_to_snapshot_name, warnings
            ),
            "groups": sorted(group_names),
        }
        boundary = _boundary_document(entry, where, policy_documents, warnings)
        if boundary is not None:
            definition["boundary"] = boundary
        users[user_name] = definition
    users = dict(sorted(users.items()))
    groups = dict(sorted(groups.items()))

    roles: dict[str, Any] = {}
    instance_profiles: dict[str, str] = {}
    profile_owner: dict[str, str] = {}
    for index, entry in enumerate(sorted(roles_raw, key=lambda item: str(item.get("RoleName", "")))):
        where = f"RoleDetailList[{index}]"
        role_name = _non_empty_str(entry.get("RoleName"), f"{where}.RoleName")
        if role_name in roles:
            raise AuthorizationDetailsError(f"{where}: duplicate role name {role_name!r}")
        definition = {
            "inline_policies": _inline_policies(entry, "RolePolicyList", where),
            "managed_policies": _attached_policy_names(
                entry, "AttachedManagedPolicies", where, arn_to_snapshot_name, warnings
            ),
        }
        trust = entry.get("AssumeRolePolicyDocument")
        if trust is not None:
            trust_doc = _parse_document(trust, f"{where}.AssumeRolePolicyDocument")
            statements = trust_doc.get("Statement")
            # The snapshot loader requires a non-empty Statement list when a
            # trust_policy is present; an empty trust document means the role
            # has no trust policy, so omit it (matching a role without one).
            if isinstance(statements, dict) or (isinstance(statements, list) and statements):
                definition["trust_policy"] = trust_doc
        boundary = _boundary_document(entry, where, policy_documents, warnings)
        if boundary is not None:
            definition["boundary"] = boundary
        roles[role_name] = definition

        profile_list = entry.get("InstanceProfileList") or []
        if not isinstance(profile_list, list) or not all(isinstance(item, dict) for item in profile_list):
            raise AuthorizationDetailsError(f"{where}: 'InstanceProfileList' must be a list of objects")
        role_arn = entry.get("Arn")
        for profile in profile_list:
            profile_name = _non_empty_str(
                profile.get("InstanceProfileName"),
                f"{where}.InstanceProfileList[].InstanceProfileName",
            )
            profile_roles = profile.get("Roles") or []
            if not isinstance(profile_roles, list) or not all(
                isinstance(item, dict) for item in profile_roles
            ):
                warnings.append(
                    f"{where}: instance profile {profile_name!r} has malformed Roles; skipped"
                )
                continue
            if profile_roles:
                matches = any(
                    (role_arn is not None and item.get("Arn") == role_arn)
                    or item.get("RoleName") == role_name
                    for item in profile_roles
                )
                if not matches:
                    continue
            previous = profile_owner.get(profile_name)
            if previous is not None and previous != role_name:
                warnings.append(
                    f"{where}: instance profile {profile_name!r} already mapped to role "
                    f"{previous!r}; duplicate mapping for {role_name!r} ignored"
                )
                continue
            profile_owner[profile_name] = role_name
            instance_profiles[profile_name] = role_name
    roles = dict(sorted(roles.items()))
    instance_profiles = dict(sorted(instance_profiles.items()))

    warnings.append(
        "AWS authorization details do not include IAM login profiles; imported users default to login_profile=false"
    )
    warnings.append(
        "AWS authorization details do not include Lambda functions; the snapshot 'functions' map is empty"
    )

    snapshot: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "name": name,
        "account_id": account_id,
        "region": region,
        "users": users,
        "groups": groups,
        "roles": roles,
        "managed_policies": managed_policies,
        "instance_profiles": instance_profiles,
    }
    return snapshot, warnings
