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
from iam_pe.rules.modify_boundary import ModifyPermissionsBoundaryRule
from iam_pe.targets import ADMIN_EQUIVALENT, is_privileged

USER_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:user"
ROLE_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:role"
ALICE_ARN = f"{USER_PREFIX}/alice"
ROLE_ARN = f"{ROLE_PREFIX}/ops-role"
RESTRICTED_ROLE_ARN = f"{ROLE_PREFIX}/restricted-admin"
S3_ONLY = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*", sid="ReadBucket"))


def _put_user(resource: str = ALICE_ARN, **extra) -> dict:
    return policy(allow("iam:PutUserPermissionsBoundary", resource, sid="PutBoundary", **extra))


def _delete_user(resource: str = ALICE_ARN, **extra) -> dict:
    return policy(allow("iam:DeleteUserPermissionsBoundary", resource, sid="DeleteBoundary", **extra))


def test_put_user_boundary_self_escalation_confirms():
    boundary = policy(
        allow("iam:PutUserPermissionsBoundary", ALICE_ARN, sid="BoundaryAllowsPut"),
        allow("s3:GetObject", "*", sid="BoundaryReads"),
    )
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"modify": _put_user(), "admin": ADMIN_POLICY},
                    boundary=boundary,
                )
            }
        )
    )
    # Sanity: the restrictive boundary blocks admin-equivalence today.
    assert not is_privileged(acct, acct.principals["user:alice"])
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-MODIFY-PERMISSIONS-BOUNDARY")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:PutUserPermissionsBoundary",
        "*",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].decision.evidence[0].sid == "PutBoundary"
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-MODIFY-PERMISSIONS-BOUNDARY")
    ]


def test_delete_user_boundary_self_escalation_confirms():
    boundary = policy(
        allow("iam:DeleteUserPermissionsBoundary", ALICE_ARN, sid="BoundaryAllowsDelete"),
        allow("s3:GetObject", "*", sid="BoundaryReads"),
    )
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"modify": _delete_user(), "admin": ADMIN_POLICY},
                    boundary=boundary,
                )
            }
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:alice", ADMIN_EQUIVALENT)]
    assert [step.action for step in result.edges[0].steps] == [
        "iam:DeleteUserPermissionsBoundary",
        "*",
    ]
    assert result.edges[0].steps[0].decision.evidence[0].sid == "DeleteBoundary"


def test_delete_boundary_without_existing_boundary_is_not_a_candidate():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "modify": _delete_user(),
                        "read": S3_ONLY,
                    }
                )
            }
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_boundary_change_does_not_invent_admin_identity_permissions():
    boundary = policy(
        allow("iam:PutUserPermissionsBoundary", ALICE_ARN, sid="BoundaryAllowsPut"),
        allow("s3:GetObject", "*", sid="BoundaryReads"),
    )
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"modify": _put_user(), "read": S3_ONLY},
                    boundary=boundary,
                )
            }
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_in_identity_policy_blocks_self_escalation():
    boundary = policy(allow("iam:PutUserPermissionsBoundary", ALICE_ARN, sid="BoundaryAllowsPut"))
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "modify": _put_user(),
                        "deny-admin": policy(deny("*", "*", sid="DenyAdmin")),
                    },
                    boundary=boundary,
                )
            }
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_put_role_boundary_self_escalation_confirms():
    boundary = policy(
        allow("iam:PutRolePermissionsBoundary", ROLE_ARN, sid="BoundaryAllowsPut"),
        allow("s3:GetObject", "*", sid="BoundaryReads"),
    )
    acct = account(
        snapshot(
            roles={
                "ops-role": role(
                    inline={
                        "admin": ADMIN_POLICY,
                        "modify": policy(
                            allow("iam:PutRolePermissionsBoundary", ROLE_ARN, sid="PutRoleBoundary")
                        ),
                    },
                    boundary=boundary,
                )
            }
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:ops-role", ADMIN_EQUIVALENT)]
    assert [step.action for step in result.edges[0].steps] == [
        "iam:PutRolePermissionsBoundary",
        "*",
    ]


def test_delete_role_boundary_self_escalation_confirms():
    boundary = policy(
        allow("iam:DeleteRolePermissionsBoundary", ROLE_ARN, sid="BoundaryAllowsDelete"),
        allow("s3:GetObject", "*", sid="BoundaryReads"),
    )
    acct = account(
        snapshot(
            roles={
                "ops-role": role(
                    inline={
                        "admin": ADMIN_POLICY,
                        "modify": policy(
                            allow(
                                "iam:DeleteRolePermissionsBoundary",
                                ROLE_ARN,
                                sid="DeleteRoleBoundary",
                            )
                        ),
                    },
                    boundary=boundary,
                )
            }
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:ops-role", ADMIN_EQUIVALENT)]
    assert [step.action for step in result.edges[0].steps] == [
        "iam:DeleteRolePermissionsBoundary",
        "*",
    ]


def _bob_trust() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": f"{USER_PREFIX}/bob"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def test_put_role_boundary_on_assumable_role_confirms():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": policy(
                            allow(
                                "iam:PutRolePermissionsBoundary",
                                RESTRICTED_ROLE_ARN,
                                sid="PutRoleBoundary",
                            ),
                            allow("sts:AssumeRole", RESTRICTED_ROLE_ARN, sid="AssumeRestricted"),
                        )
                    }
                )
            },
            roles={
                "restricted-admin": role(
                    inline={"admin": ADMIN_POLICY},
                    trust=_bob_trust(),
                    boundary=S3_ONLY,
                )
            },
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", ADMIN_EQUIVALENT)]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:PutRolePermissionsBoundary",
        "*",
        "sts:AssumeRole",
        "sts:AssumeRole",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 4
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:bob", ADMIN_EQUIVALENT, "PE-MODIFY-PERMISSIONS-BOUNDARY")
    ]


def test_already_privileged_role_is_not_a_boundary_assume_candidate():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePermissionsBoundary", RESTRICTED_ROLE_ARN),
                            allow("sts:AssumeRole", RESTRICTED_ROLE_ARN),
                        )
                    }
                )
            },
            roles={
                "restricted-admin": role(inline={"admin": ADMIN_POLICY}, trust=_bob_trust())
            },
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_role_without_admin_identity_is_not_a_boundary_assume_candidate():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePermissionsBoundary", RESTRICTED_ROLE_ARN),
                            allow("sts:AssumeRole", RESTRICTED_ROLE_ARN),
                        )
                    }
                )
            },
            roles={
                "restricted-admin": role(
                    inline={"read": S3_ONLY},
                    trust=_bob_trust(),
                    boundary=S3_ONLY,
                )
            },
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_assume_denied_by_trust_blocks_role_boundary_escalation():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePermissionsBoundary", RESTRICTED_ROLE_ARN),
                            allow("sts:AssumeRole", RESTRICTED_ROLE_ARN),
                        )
                    }
                )
            },
            roles={
                "restricted-admin": role(
                    inline={"admin": ADMIN_POLICY},
                    trust={
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Effect": "Allow",
                                "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }
                        ],
                    },
                    boundary=S3_ONLY,
                )
            },
        )
    )
    result = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_boundary_action_is_unconfirmed_until_context_supplied():
    boundary = policy(
        allow(
            "iam:PutUserPermissionsBoundary",
            ALICE_ARN,
            sid="BoundaryPutIfMfa",
            Condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}},
        )
    )
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"admin": ADMIN_POLICY, "modify": _put_user()},
                    boundary=boundary,
                )
            }
        )
    )
    without_context = ModifyPermissionsBoundaryRule().evaluate(acct)
    assert without_context.edges == []
    assert [(e.src, e.dst) for e in without_context.unconfirmed] == [
        ("user:alice", ADMIN_EQUIVALENT)
    ]
    assert [step.decision.effect.value for step in without_context.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
    ]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}

    with_context = ModifyPermissionsBoundaryRule().evaluate(
        acct, {"aws:MultiFactorAuthPresent": "true"}
    )
    assert [(e.src, e.dst) for e in with_context.edges] == [("user:alice", ADMIN_EQUIVALENT)]
    assert with_context.unconfirmed == []
    confirmed_report = analyze_account(acct, context={"aws:MultiFactorAuthPresent": "true"})
    assert [(f["source"], f["target"], f["rule"]) for f in confirmed_report["findings"]] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-MODIFY-PERMISSIONS-BOUNDARY")
    ]
