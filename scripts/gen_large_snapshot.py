#!/usr/bin/env python3
"""Generate a deterministic synthetic large iam-pe snapshot.

Example (the defaults):

    python scripts/gen_large_snapshot.py -o large-snapshot.json

The generated account is intentionally simple and non-escalating apart from
one seeded PassRole-to-Lambda path, so the benchmark exercises parsing and rule
evaluation without flooding the report with findings.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

SCHEMA = "iam-pe.snapshot/v1"


def generate_snapshot(
    *,
    roles: int = 5000,
    users: int = 50,
    policies: int = 20000,
    groups: int = 10,
    account_id: str = "123456789012",
    region: str = "us-east-1",
    name: str = "synthetic-large-account",
) -> dict[str, Any]:
    if roles < 0 or users < 0 or policies < 0 or groups < 0:
        raise ValueError("roles, users, policies and groups must be non-negative")
    if len(account_id) != 12 or not account_id.isdigit():
        raise ValueError("account_id must be a 12-digit string")

    read_only_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadOnly",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": "*",
            }
        ],
    }

    managed_policies: dict[str, Any] = {}
    for index in range(policies):
        policy_name = f"ManagedPolicy{index:05d}"
        managed_policies[policy_name] = {
            "arn": f"arn:aws:iam::{account_id}:policy/{policy_name}",
            "default_version": "v1",
            "versions": {"v1": read_only_policy},
        }

    group_map: dict[str, Any] = {}
    group_policy_name = None
    if groups:
        group_policy_name = "SharedReadOnly"
        managed_policies.setdefault(
            group_policy_name,
            {
                "arn": f"arn:aws:iam::{account_id}:policy/{group_policy_name}",
                "default_version": "v1",
                "versions": {"v1": read_only_policy},
            },
        )
        for index in range(groups):
            group_map[f"group-{index:04d}"] = {
                "inline_policies": {},
                "managed_policies": [group_policy_name],
            }

    user_map: dict[str, Any] = {}
    for index in range(users):
        user_name = f"user-{index:05d}"
        user_map[user_name] = {
            "inline_policies": {"readonly": read_only_policy},
            "managed_policies": [],
            "groups": [],
        }

    role_map: dict[str, Any] = {}
    lambda_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    for index in range(roles):
        role_name = f"role-{index:05d}"
        role_map[role_name] = {
            "trust_policy": lambda_trust,
            "inline_policies": {},
            "managed_policies": [],
        }

    # A single seeded escalation path makes the benchmark report one real path
    # instead of an empty result, while keeping the rest of the account inert.
    if roles and users:
        admin_role_name = "synthetic-admin-role"
        role_map[admin_role_name] = {
            "trust_policy": lambda_trust,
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
        user_map["synthetic-path-user"] = {
            "inline_policies": {
                "path": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "PassAdminRole",
                            "Effect": "Allow",
                            "Action": "iam:PassRole",
                            "Resource": (
                                f"arn:aws:iam::{account_id}:role/{admin_role_name}"
                            ),
                        },
                        {
                            "Sid": "ManageFunctions",
                            "Effect": "Allow",
                            "Action": [
                                "lambda:CreateFunction",
                                "lambda:InvokeFunction",
                            ],
                            "Resource": "*",
                        },
                    ],
                }
            },
            "managed_policies": [],
            "groups": [],
        }

    return {
        "schema": SCHEMA,
        "name": name,
        "account_id": account_id,
        "region": region,
        "users": user_map,
        "groups": group_map,
        "roles": role_map,
        "managed_policies": managed_policies,
        "functions": {},
        "instance_profiles": {},
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic synthetic large iam-pe snapshot"
    )
    parser.add_argument(
        "-o",
        "--output",
        default="large-snapshot.json",
        help="output snapshot path (default: large-snapshot.json)",
    )
    parser.add_argument("--roles", type=int, default=5000, help="number of base roles")
    parser.add_argument("--users", type=int, default=50, help="number of base users")
    parser.add_argument("--policies", type=int, default=20000, help="number of managed policies")
    parser.add_argument("--groups", type=int, default=10, help="number of groups")
    parser.add_argument("--account-id", default="123456789012", help="12-digit account ID")
    parser.add_argument("--region", default="us-east-1", help="region for the snapshot")
    parser.add_argument("--name", default="synthetic-large-account", help="snapshot name")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    snapshot = generate_snapshot(
        roles=args.roles,
        users=args.users,
        policies=args.policies,
        groups=args.groups,
        account_id=args.account_id,
        region=args.region,
        name=args.name,
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(snapshot, separators=(",", ":")) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
