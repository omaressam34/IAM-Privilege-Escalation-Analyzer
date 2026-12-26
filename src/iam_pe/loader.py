"""Load offline account snapshots (``iam-pe.snapshot/v1``) into the data model."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

from .models import (
    Account,
    Group,
    InstanceProfile,
    LambdaFunction,
    ManagedPolicy,
    PolicyDocument,
    Principal,
    Statement,
)

SNAPSHOT_SCHEMA = "iam-pe.snapshot/v1"


class SnapshotError(ValueError):
    """Raised when a snapshot or policy document is malformed."""


def load_snapshot(path: str | Path) -> Account:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"{path}: invalid JSON: {exc}") from exc
    return parse_snapshot(data, source=str(path))


def _as_str_tuple(value: Any, where: str) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise SnapshotError(f"{where}: expected a string or a non-empty list of strings")


def _normalize_principal(value: Any, where: str) -> dict[str, tuple[str, ...]]:
    if isinstance(value, str):
        if value != "*":
            raise SnapshotError(f"{where}: a string principal must be '*'")
        return {"*": ("*",)}
    if not isinstance(value, dict) or not value:
        raise SnapshotError(f"{where}: expected '*' or a non-empty object")
    out: dict[str, tuple[str, ...]] = {}
    for kind, entries in value.items():
        if kind == "*":
            out["*"] = ("*",)
            continue
        out[kind] = _as_str_tuple(entries, f"{where}.{kind}")
    return out


def _parse_statement(raw: Any, where: str, *, is_trust: bool) -> Statement:
    if not isinstance(raw, dict):
        raise SnapshotError(f"{where}: statement must be a JSON object")

    effect_raw = raw.get("Effect")
    if not isinstance(effect_raw, str) or effect_raw.lower() not in ("allow", "deny"):
        raise SnapshotError(f"{where}: 'Effect' must be 'Allow' or 'Deny'")
    effect = "Allow" if effect_raw.lower() == "allow" else "Deny"

    has_action = "Action" in raw
    has_not_action = "NotAction" in raw
    if has_action == has_not_action:
        raise SnapshotError(f"{where}: exactly one of 'Action' or 'NotAction' is required")
    if has_action:
        actions = _as_str_tuple(raw["Action"], f"{where}.Action")
        not_actions = None
    else:
        actions = ()
        not_actions = _as_str_tuple(raw["NotAction"], f"{where}.NotAction")

    has_resource = "Resource" in raw
    has_not_resource = "NotResource" in raw
    if has_resource and has_not_resource:
        raise SnapshotError(f"{where}: 'Resource' and 'NotResource' are mutually exclusive")
    if has_resource:
        resources = _as_str_tuple(raw["Resource"], f"{where}.Resource")
        not_resources = None
    elif has_not_resource:
        resources = ()
        not_resources = _as_str_tuple(raw["NotResource"], f"{where}.NotResource")
    else:
        if not is_trust:
            raise SnapshotError(f"{where}: 'Resource' or 'NotResource' is required")
        resources = ()
        not_resources = None

    if "Principal" in raw and "NotPrincipal" in raw:
        raise SnapshotError(f"{where}: 'Principal' and 'NotPrincipal' are mutually exclusive")
    principal = _normalize_principal(raw["Principal"], f"{where}.Principal") if "Principal" in raw else None
    not_principal = _normalize_principal(raw["NotPrincipal"], f"{where}.NotPrincipal") if "NotPrincipal" in raw else None

    condition = raw.get("Condition")
    if condition is not None and not isinstance(condition, dict):
        raise SnapshotError(f"{where}: 'Condition' must be an object")

    sid = raw.get("Sid")
    if sid is not None and not isinstance(sid, str):
        raise SnapshotError(f"{where}: 'Sid' must be a string")

    return Statement(
        sid=sid,
        effect=effect,
        actions=actions,
        not_actions=not_actions,
        resources=resources,
        not_resources=not_resources,
        principal=principal,
        not_principal=not_principal,
        condition=condition,
    )


def parse_policy(doc: Any, name: str, *, is_trust: bool = False) -> PolicyDocument:
    if not isinstance(doc, dict):
        raise SnapshotError(f"{name}: policy document must be a JSON object")
    raw_statements = doc.get("Statement")
    if isinstance(raw_statements, dict):
        raw_statements = [raw_statements]
    if not isinstance(raw_statements, list) or not raw_statements:
        raise SnapshotError(f"{name}: 'Statement' must be a non-empty list or object")
    statements = tuple(
        _parse_statement(raw, f"{name}.Statement[{index}]", is_trust=is_trust)
        for index, raw in enumerate(raw_statements)
    )
    return PolicyDocument(name=name, statements=statements, raw=doc)


def _policies_map(definition: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    value = definition.get(key) or {}
    if not isinstance(value, dict):
        raise SnapshotError(f"{where}: '{key}' must be an object")
    return value


def _str_list(definition: dict[str, Any], key: str, where: str) -> list[str]:
    value = definition.get(key) or []
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise SnapshotError(f"{where}: '{key}' must be a list of strings")
    return value


def _fill_policies(
    principal: Principal,
    definition: dict[str, Any],
    managed: dict[str, PolicyDocument],
    groups: dict[str, Group],
    where: str,
    *,
    allow_groups: bool,
) -> None:
    for policy_name, doc in _policies_map(definition, "inline_policies", where).items():
        principal.inline_policies[policy_name] = parse_policy(doc, f"inline:{principal.id}:{policy_name}")

    for managed_name in _str_list(definition, "managed_policies", where):
        if managed_name not in managed:
            raise SnapshotError(f"{where}: references unknown managed policy {managed_name!r}")
        principal.managed_policies[managed_name] = managed[managed_name]

    boundary = definition.get("boundary")
    if boundary is not None:
        principal.boundary = parse_policy(boundary, f"boundary:{principal.id}")

    if allow_groups:
        group_names = _str_list(definition, "groups", where)
        principal.groups = tuple(group_names)
        for group_name in group_names:
            group = groups.get(group_name)
            if group is None:
                raise SnapshotError(f"{where}: references unknown group {group_name!r}")
            for policy_name, policy in group.policies.items():
                principal.group_policies[f"group:{group_name}:{policy_name}"] = policy


def _parse_managed_policy(name: str, raw: Any, where: str) -> ManagedPolicy:
    """Parse a single-document managed policy or a versioned wrapper."""
    if isinstance(raw, dict) and ("versions" in raw or "default_version" in raw):
        if "Statement" in raw:
            raise SnapshotError(f"{where}: a versioned managed policy cannot also have 'Statement'")
        versions_raw = raw.get("versions")
        if not isinstance(versions_raw, dict) or not versions_raw:
            raise SnapshotError(f"{where}: 'versions' must be a non-empty object")
        default_version = raw.get("default_version")
        if not isinstance(default_version, str) or not default_version:
            raise SnapshotError(f"{where}: 'default_version' must be a non-empty string")
        if default_version not in versions_raw:
            raise SnapshotError(f"{where}: default_version {default_version!r} is not in 'versions'")
        arn = raw.get("arn")
        if arn is not None and (not isinstance(arn, str) or not arn):
            raise SnapshotError(f"{where}: 'arn' must be a non-empty string when present")
        versions: dict[str, PolicyDocument] = {}
        for version_id, doc in versions_raw.items():
            if not isinstance(version_id, str) or not version_id:
                raise SnapshotError(f"{where}: version IDs must be non-empty strings")
            parsed = parse_policy(doc, f"managed:{name}:{version_id}")
            # Every version is referenced by the policy's canonical name in
            # evaluation evidence; the version ID is carried by the map key.
            versions[version_id] = replace(parsed, name=f"managed:{name}")
        return ManagedPolicy(
            name=name, default_version=default_version, versions=versions, arn=arn
        )
    document = parse_policy(raw, f"managed:{name}")
    return ManagedPolicy(name=name, default_version="v1", versions={"v1": document})


def parse_snapshot(data: Any, *, source: str = "<snapshot>") -> Account:
    if not isinstance(data, dict):
        raise SnapshotError(f"{source}: snapshot must be a JSON object")
    schema = data.get("schema")
    if schema != SNAPSHOT_SCHEMA:
        raise SnapshotError(f"{source}: unsupported schema {schema!r} (expected {SNAPSHOT_SCHEMA!r})")
    for key in ("name", "account_id", "region"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise SnapshotError(f"{source}: '{key}' must be a non-empty string")
    account_id: str = data["account_id"]

    managed_raw = data.get("managed_policies") or {}
    if not isinstance(managed_raw, dict):
        raise SnapshotError(f"{source}: 'managed_policies' must be an object")
    managed_models = {
        name: _parse_managed_policy(name, raw, f"{source}: managed policy {name!r}")
        for name, raw in managed_raw.items()
    }
    managed = {name: policy.document for name, policy in managed_models.items()}

    groups_raw = data.get("groups") or {}
    if not isinstance(groups_raw, dict):
        raise SnapshotError(f"{source}: 'groups' must be an object")
    groups: dict[str, Group] = {}
    for group_name, group_def in groups_raw.items():
        where = f"{source}: group {group_name!r}"
        if not isinstance(group_def, dict):
            raise SnapshotError(f"{where} must be an object")
        policies: dict[str, PolicyDocument] = {}
        for policy_name, doc in _policies_map(group_def, "inline_policies", where).items():
            policies[policy_name] = parse_policy(doc, f"inline:group:{group_name}:{policy_name}")
        for managed_name in _str_list(group_def, "managed_policies", where):
            if managed_name not in managed:
                raise SnapshotError(f"{where}: references unknown managed policy {managed_name!r}")
            policies[managed_name] = managed[managed_name]
        groups[group_name] = Group(name=group_name, policies=policies)

    principals: dict[str, Principal] = {}

    users_raw = data.get("users") or {}
    if not isinstance(users_raw, dict):
        raise SnapshotError(f"{source}: 'users' must be an object")
    for user_name, user_def in users_raw.items():
        where = f"{source}: user {user_name!r}"
        if not isinstance(user_def, dict):
            raise SnapshotError(f"{where} must be an object")
        login_profile = user_def.get("login_profile", False)
        if not isinstance(login_profile, bool):
            raise SnapshotError(f"{where}: 'login_profile' must be a boolean")
        principal = Principal(
            kind="user",
            name=user_name,
            arn=f"arn:aws:iam::{account_id}:user/{user_name}",
            login_profile=login_profile,
        )
        _fill_policies(principal, user_def, managed, groups, where, allow_groups=True)
        principals[principal.id] = principal

    roles_raw = data.get("roles") or {}
    if not isinstance(roles_raw, dict):
        raise SnapshotError(f"{source}: 'roles' must be an object")
    for role_name, role_def in roles_raw.items():
        where = f"{source}: role {role_name!r}"
        if not isinstance(role_def, dict):
            raise SnapshotError(f"{where} must be an object")
        principal = Principal(kind="role", name=role_name, arn=f"arn:aws:iam::{account_id}:role/{role_name}")
        _fill_policies(principal, role_def, managed, groups, where, allow_groups=False)
        trust = role_def.get("trust_policy")
        if trust is not None:
            principal.trust_policy = parse_policy(trust, f"trust:{principal.id}", is_trust=True)
        principals[principal.id] = principal

    functions_raw = data.get("functions") or {}
    if not isinstance(functions_raw, dict):
        raise SnapshotError(f"{source}: 'functions' must be an object")
    functions: dict[str, LambdaFunction] = {}
    for function_name, function_def in functions_raw.items():
        where = f"{source}: function {function_name!r}"
        if not isinstance(function_def, dict):
            raise SnapshotError(f"{where} must be an object")
        role_name = function_def.get("role")
        if not isinstance(role_name, str) or not role_name:
            raise SnapshotError(f"{where}: 'role' must be a non-empty string")
        role_id = f"role:{role_name}"
        if role_id not in principals:
            raise SnapshotError(f"{where}: references unknown role {role_name!r}")
        triggers_raw = function_def.get("triggers", [])
        if not isinstance(triggers_raw, list) or not all(
            isinstance(item, str) and item for item in triggers_raw
        ):
            raise SnapshotError(f"{where}: 'triggers' must be a list of non-empty strings")
        functions[function_name] = LambdaFunction(
            name=function_name,
            arn=f"arn:aws:lambda:{data['region']}:{account_id}:function:{function_name}",
            role_id=role_id,
            triggers=tuple(triggers_raw),
        )

    profiles_present = "instance_profiles" in data
    profiles_raw = data.get("instance_profiles") or {}
    if not isinstance(profiles_raw, dict):
        raise SnapshotError(f"{source}: 'instance_profiles' must be an object")
    instance_profiles: dict[str, InstanceProfile] = {}
    for profile_name, profile_def in profiles_raw.items():
        where = f"{source}: instance profile {profile_name!r}"
        if isinstance(profile_def, str):
            role_name = profile_def
        elif isinstance(profile_def, dict):
            role_name = profile_def.get("role")
            if not isinstance(role_name, str) or not role_name:
                raise SnapshotError(f"{where}: 'role' must be a non-empty string")
        else:
            raise SnapshotError(f"{where}: expected a role name or an object with 'role'")
        role_id = f"role:{role_name}"
        if role_id not in principals:
            raise SnapshotError(f"{where}: references unknown role {role_name!r}")
        instance_profiles[profile_name] = InstanceProfile(
            name=profile_name,
            arn=f"arn:aws:iam::{account_id}:instance-profile/{profile_name}",
            role_id=role_id,
        )

    return Account(
        schema=schema,
        name=data["name"],
        account_id=account_id,
        region=data["region"],
        principals=principals,
        groups=groups,
        functions=functions,
        managed_policies=managed_models,
        instance_profiles=instance_profiles,
        instance_profiles_present=profiles_present,
    )
