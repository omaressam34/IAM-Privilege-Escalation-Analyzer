import pytest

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
from iam_pe.loader import SnapshotError
from iam_pe.rules.login_profile import CreateLoginProfileRule, UpdateLoginProfileRule

USER_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:user"
ROLE_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:role"
ADMIN_USER_ARN = f"{USER_PREFIX}/admin-user"
READER_POLICY = policy(allow("s3:GetObject", "arn:aws:s3:::ops-bucket/*", sid="ReadBucket"))


def _login_profile(action: str, resource: str, sid: str = "LoginProfileAction") -> dict:
    return policy(allow(action, resource, sid=sid))


def test_loader_defaults_login_profile_to_false():
    acct = account(snapshot(users={"alice": user(inline={"p": READER_POLICY})}))
    assert acct.principals["user:alice"].login_profile is False


def test_loader_rejects_non_boolean_login_profile():
    with pytest.raises(SnapshotError, match="'login_profile' must be a boolean"):
        account(snapshot(users={"alice": {"inline_policies": {}, "login_profile": "yes"}}))


def test_create_login_profile_for_admin_without_profile_produces_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _login_profile("iam:CreateLoginProfile", ADMIN_USER_ARN)}
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            }
        )
    )
    result = CreateLoginProfileRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "user:admin-user", "PE-CREATE-LOGIN-PROFILE")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:CreateLoginProfile", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == ADMIN_USER_ARN
    assert edge.steps[0].description == "Create a console login profile (password) for user:admin-user"
    assert edge.steps[1].decision.evidence[0].sid == "All"
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        (
            "user:alice",
            "user:admin-user",
            "PE-CREATE-LOGIN-PROFILE",
            ["user:alice", "user:admin-user"],
        )
    ]


def test_update_login_profile_for_admin_with_profile_produces_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _login_profile("iam:UpdateLoginProfile", ADMIN_USER_ARN)}
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=True),
            }
        )
    )
    result = UpdateLoginProfileRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "user:admin-user", "PE-UPDATE-LOGIN-PROFILE")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:UpdateLoginProfile", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].description == "Reset the console login password for user:admin-user"
    assert result.unconfirmed == []


def test_create_login_profile_requires_absent_profile():
    # With an existing profile the API fails (EntityAlreadyExists); the same
    # permission is not a valid CreateLoginProfile escalation edge.
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _login_profile("iam:CreateLoginProfile", ADMIN_USER_ARN)}
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=True),
            }
        )
    )
    result = CreateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_update_login_profile_requires_existing_profile():
    # Without a login profile the API fails (NoSuchEntity).
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _login_profile("iam:UpdateLoginProfile", ADMIN_USER_ARN)}
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            }
        )
    )
    result = UpdateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_only_matching_rule_applies_for_login_profile_state():
    inline = {
        "both": policy(
            allow("iam:CreateLoginProfile", ADMIN_USER_ARN, sid="CreateLoginProfile"),
            allow("iam:UpdateLoginProfile", ADMIN_USER_ARN, sid="UpdateLoginProfile"),
        )
    }
    create_only = account(
        snapshot(
            users={
                "alice": user(inline=inline),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            }
        )
    )
    report = analyze_account(create_only)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "user:admin-user", "PE-CREATE-LOGIN-PROFILE")
    ]

    update_only = account(
        snapshot(
            users={
                "alice": user(inline=inline),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=True),
            }
        )
    )
    report = analyze_account(update_only)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "user:admin-user", "PE-UPDATE-LOGIN-PROFILE")
    ]


def test_wildcard_user_arn_confirms_update_login_profile():
    acct = account(
        snapshot(
            users={
                "bob": user(inline={"p": _login_profile("iam:UpdateLoginProfile", f"{USER_PREFIX}/*")}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=True),
            }
        )
    )
    result = UpdateLoginProfileRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", "user:admin-user")]
    assert result.edges[0].steps[0].resource == ADMIN_USER_ARN


def test_self_target_is_skipped():
    acct = account(
        snapshot(
            users={
                "admin-user": user(
                    inline={
                        "admin-full": ADMIN_POLICY,
                        "p": _login_profile("iam:UpdateLoginProfile", ADMIN_USER_ARN),
                    },
                    login_profile=True,
                )
            }
        )
    )
    result = UpdateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_non_privileged_target_is_ignored():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": _login_profile(
                            "iam:CreateLoginProfile", f"{USER_PREFIX}/reader-user"
                        )
                    }
                ),
                "reader-user": user(inline={"reader": READER_POLICY}, login_profile=False),
            }
        )
    )
    for rule in (CreateLoginProfileRule(), UpdateLoginProfileRule()):
        result = rule.evaluate(acct)
        assert result.edges == []
        assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_explicit_deny_blocks_login_profile_chain():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={
                        "allow": _login_profile("iam:CreateLoginProfile", ADMIN_USER_ARN),
                        "deny": policy(
                            deny("iam:CreateLoginProfile", "*", sid="DenyCreateLoginProfile")
                        ),
                    }
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            }
        )
    )
    result = CreateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_unknown_condition_produces_unconfirmed_chain():
    conditional = allow(
        "iam:CreateLoginProfile",
        ADMIN_USER_ARN,
        sid="CreateIfPlatform",
        Condition={"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    )
    acct = account(
        snapshot(
            users={
                "erin": user(inline={"p": policy(conditional)}),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            }
        )
    )
    result = CreateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst, e.rule_id) for e in result.unconfirmed] == [
        ("user:erin", "user:admin-user", "PE-CREATE-LOGIN-PROFILE")
    ]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
    ]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_caller_boundary_blocking_action_blocks_chain():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={"p": _login_profile("iam:CreateLoginProfile", ADMIN_USER_ARN)},
                    boundary=policy(allow("s3:GetObject", "*", sid="BoundaryReadOnly")),
                ),
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            }
        )
    )
    result = CreateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_target_boundary_capping_admin_blocks_update_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _login_profile("iam:UpdateLoginProfile", ADMIN_USER_ARN)}
                ),
                "admin-user": user(
                    inline={"admin-full": ADMIN_POLICY},
                    boundary=policy(allow("s3:GetObject", "*", sid="BoundaryReadOnly")),
                    login_profile=True,
                ),
            }
        )
    )
    result = UpdateLoginProfileRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_role_caller_produces_edge():
    acct = account(
        snapshot(
            users={"admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False)},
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
                    inline={"p": _login_profile("iam:CreateLoginProfile", ADMIN_USER_ARN)},
                )
            },
        )
    )
    result = CreateLoginProfileRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [
        ("role:ops-role", "user:admin-user")
    ]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("role:ops-role", "user:admin-user", "PE-CREATE-LOGIN-PROFILE")
    ]


def test_assumed_role_login_profile_composes_into_multi_hop_path():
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
                "admin-user": user(inline={"admin-full": ADMIN_POLICY}, login_profile=False),
            },
            roles={
                "helper-role": role(
                    trust=trust_alice,
                    inline={"p": _login_profile("iam:CreateLoginProfile", ADMIN_USER_ARN)},
                )
            },
        )
    )
    report = analyze_account(acct)
    found = {(f["source"], f["target"], f["rule"], tuple(f["path"])) for f in report["findings"]}
    assert found == {
        (
            "role:helper-role",
            "user:admin-user",
            "PE-CREATE-LOGIN-PROFILE",
            ("role:helper-role", "user:admin-user"),
        ),
        (
            "user:alice",
            "user:admin-user",
            "PE-ASSUME-ROLE",
            ("user:alice", "role:helper-role", "user:admin-user"),
        ),
    }
    chained = next(f for f in report["findings"] if f["source"] == "user:alice")
    assert chained["target"] == "user:admin-user"
    assert chained["steps"][-1]["decision"] == "ALLOW"


def test_multiple_admin_targets_emit_edges_in_sorted_order():
    acct = account(
        snapshot(
            users={
                "ivan": user(inline={"p": _login_profile("iam:UpdateLoginProfile", f"{USER_PREFIX}/*")}),
                "admin-two": user(inline={"admin-full": ADMIN_POLICY}, login_profile=True),
                "admin-one": user(inline={"admin-full": ADMIN_POLICY}, login_profile=True),
            }
        )
    )
    result = UpdateLoginProfileRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges if e.src == "user:ivan"] == [
        ("user:ivan", "user:admin-one"),
        ("user:ivan", "user:admin-two"),
    ]
    report = analyze_account(acct)
    assert [(f["source"], f["target"]) for f in report["findings"]] == [
        ("user:ivan", "user:admin-one"),
        ("user:ivan", "user:admin-two"),
    ]
