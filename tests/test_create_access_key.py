from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    account,
    allow,
    deny,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.rules.create_access_key import CreateAccessKeyRule

USER_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:user"
ROLE_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:role"
ADMIN_USER_ARN = f"{USER_PREFIX}/admin-user"
ADMIN_ONE_ARN = f"{USER_PREFIX}/admin-one"
ADMIN_TWO_ARN = f"{USER_PREFIX}/admin-two"
READER_POLICY = policy(allow("s3:GetObject", "arn:aws:s3:::ops-bucket/*", sid="ReadBucket"))


def _create_key(resource: str, sid: str = "CreateAccessKey") -> dict:
    return policy(allow("iam:CreateAccessKey", resource, sid=sid))


def test_create_access_key_for_admin_user_produces_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(inline={"p": _create_key(ADMIN_USER_ARN)}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "user:admin-user", "PE-CREATE-ACCESS-KEY")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:CreateAccessKey", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == ADMIN_USER_ARN
    assert edge.steps[0].decision.evidence[0].sid == "CreateAccessKey"
    assert edge.steps[1].decision.evidence[0].sid == "All"
    assert edge.steps[1].decision.evidence[0].policy == "inline:user:admin-user:admin-full"
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "user:admin-user", "PE-CREATE-ACCESS-KEY")
    ]
    assert report["findings"][0]["path"] == ["user:alice", "user:admin-user"]
    assert report["unconfirmed"] == []


def test_wildcard_user_arn_confirms():
    acct = account(
        snapshot(
            users={
                "bob": user(inline={"p": _create_key(f"{USER_PREFIX}/*")}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", "user:admin-user")]
    assert result.edges[0].steps[0].resource == ADMIN_USER_ARN


def test_wildcard_action_confirms():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:Create*", "*", sid="CreateActions"))}
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", "user:admin-user")]


def test_own_user_is_skipped():
    acct = account(
        snapshot(
            users={
                "carol": user(
                    inline={"p": _create_key(f"{USER_PREFIX}/carol", sid="CreateOwnKey")}
                )
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_unrelated_permission_is_not_flagged():
    acct = account(
        snapshot(
            users={
                "frank": user(inline={"p": READER_POLICY}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_blocks_chain():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={
                        "allow": _create_key(ADMIN_USER_ARN),
                        "deny": policy(deny("iam:CreateAccessKey", "*", sid="DenyCreateKey")),
                    }
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_scoped_deny_on_other_user_still_confirms():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={
                        "allow": _create_key(f"{USER_PREFIX}/*"),
                        "deny": policy(deny("iam:CreateAccessKey", f"{USER_PREFIX}/other", sid="DenyOther")),
                    }
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
                "other": user(inline={"reader": READER_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:dave", "user:admin-user")]


def test_unknown_condition_produces_unconfirmed():
    conditional = allow(
        "iam:CreateAccessKey",
        ADMIN_USER_ARN,
        sid="CreateKeyIf",
        Condition={"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}},
    )
    acct = account(
        snapshot(
            users={
                "erin": user(inline={"p": policy(conditional)}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst, e.rule_id) for e in result.unconfirmed] == [
        ("user:erin", "user:admin-user", "PE-CREATE-ACCESS-KEY")
    ]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
    ]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_non_privileged_target_is_ignored():
    acct = account(
        snapshot(
            users={
                "frank": user(inline={"p": _create_key(f"{USER_PREFIX}/reader-user")}),
                "reader-user": user(inline={"reader": READER_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_role_caller_produces_edge():
    acct = account(
        snapshot(
            users={"admin-user": user(inline={"admin-full": ADMIN_POLICY})},
            roles={
                "ops-role": role(
                    trust={
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    },
                    inline={"p": _create_key(ADMIN_USER_ARN)},
                )
            },
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:ops-role", "user:admin-user")]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("role:ops-role", "user:admin-user", "PE-CREATE-ACCESS-KEY")
    ]


def test_permission_boundary_blocking_create_blocks_chain():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={"p": _create_key(ADMIN_USER_ARN)},
                    boundary=policy(allow("s3:GetObject", "*", sid="BoundaryReadOnly")),
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_multiple_admin_users_each_get_a_finding_in_sorted_order():
    acct = account(
        snapshot(
            users={
                "ivan": user(inline={"p": _create_key("*")}),
                "admin-two": user(inline={"admin-full": ADMIN_POLICY}),
                "admin-one": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    # The admin users also satisfy the rule as callers for each other; the graph
    # drops paths whose source is already privileged, so only ivan is reported.
    assert [(e.src, e.dst) for e in result.edges if e.src == "user:ivan"] == [
        ("user:ivan", "user:admin-one"),
        ("user:ivan", "user:admin-two"),
    ]
    report = analyze_account(acct)
    assert [(f["source"], f["target"]) for f in report["findings"]] == [
        ("user:ivan", "user:admin-one"),
        ("user:ivan", "user:admin-two"),
    ]


def test_callers_are_emitted_in_sorted_order():
    acct = account(
        snapshot(
            users={
                "bob": user(inline={"p": _create_key(ADMIN_USER_ARN)}),
                "alice": user(inline={"p": _create_key(ADMIN_USER_ARN)}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            }
        )
    )
    result = CreateAccessKeyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [
        ("user:alice", "user:admin-user"),
        ("user:bob", "user:admin-user"),
    ]


def test_assumed_role_create_key_composes_into_multi_hop_path():
    trust_alice = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"{USER_PREFIX}/alice"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("sts:AssumeRole", f"{ROLE_PREFIX}/helper-role", sid="AssumeHelper")
                        )
                    }
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}),
            },
            roles={
                "helper-role": role(trust=trust_alice, inline={"p": _create_key(ADMIN_USER_ARN)})
            },
        )
    )
    report = analyze_account(acct)
    found = {(f["source"], f["target"], f["rule"], tuple(f["path"])) for f in report["findings"]}
    assert found == {
        (
            "role:helper-role",
            "user:admin-user",
            "PE-CREATE-ACCESS-KEY",
            ("role:helper-role", "user:admin-user"),
        ),
        (
            "user:alice",
            "user:admin-user",
            "PE-ASSUME-ROLE",
            ("user:alice", "role:helper-role", "user:admin-user"),
        ),
    }
