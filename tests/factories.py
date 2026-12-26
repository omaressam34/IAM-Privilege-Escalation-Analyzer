"""Small builders for in-memory test snapshots."""

from __future__ import annotations

from typing import Any

from iam_pe.loader import parse_snapshot
from iam_pe.models import Account

ACCOUNT_ID = "111122223333"
REGION = "us-east-1"
ADMIN_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-admin"
READONLY_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/lambda-readonly"

LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}
EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}
    ],
}


def policy(*statements: dict[str, Any]) -> dict[str, Any]:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(action: Any, resource: Any, sid: str | None = None, **extra: Any) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Allow", "Action": action, "Resource": resource, **extra}
    if sid is not None:
        statement["Sid"] = sid
    return statement


def deny(action: Any, resource: Any, sid: str | None = None, **extra: Any) -> dict[str, Any]:
    statement: dict[str, Any] = {"Effect": "Deny", "Action": action, "Resource": resource, **extra}
    if sid is not None:
        statement["Sid"] = sid
    return statement


ADMIN_POLICY = policy(allow("*", "*", sid="All"))


def snapshot(
    *,
    users: dict[str, Any] | None = None,
    roles: dict[str, Any] | None = None,
    groups: dict[str, Any] | None = None,
    managed_policies: dict[str, Any] | None = None,
    functions: dict[str, Any] | None = None,
    instance_profiles: dict[str, Any] | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema": "iam-pe.snapshot/v1",
        "name": "test-scenario",
        "account_id": ACCOUNT_ID,
        "region": REGION,
        "users": users or {},
        "groups": groups or {},
        "roles": roles or {},
        "managed_policies": managed_policies or {},
        "functions": functions or {},
    }
    if instance_profiles is not None:
        data["instance_profiles"] = instance_profiles
    return data


def account(data: dict[str, Any]) -> Account:
    return parse_snapshot(data)


def user(
    *,
    inline: dict[str, Any] | None = None,
    managed: list[str] | None = None,
    groups: list[str] | None = None,
    boundary: dict[str, Any] | None = None,
    login_profile: bool | None = None,
) -> dict[str, Any]:
    data: dict[str, Any] = {
        "inline_policies": inline or {},
        "managed_policies": managed or [],
        "groups": groups or [],
        "boundary": boundary,
    }
    if login_profile is not None:
        data["login_profile"] = login_profile
    return data


def role(
    *,
    inline: dict[str, Any] | None = None,
    trust: dict[str, Any] | None = None,
    boundary: dict[str, Any] | None = None,
    managed: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "inline_policies": inline or {},
        "trust_policy": trust if trust is not None else LAMBDA_TRUST,
        "managed_policies": managed or [],
        "boundary": boundary,
    }
