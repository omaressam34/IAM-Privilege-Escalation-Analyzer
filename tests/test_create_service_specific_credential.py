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
from iam_pe.rules.create_service_specific_credential import (
    CreateServiceSpecificCredentialRule,
)

USER_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:user"
ADMIN_USER_ARN = f"{USER_PREFIX}/admin-user"
READER_ARN = f"{USER_PREFIX}/reader-user"
S3_ONLY = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*", sid="ReadBucket"))


def _create_credential(resource: str, **extra) -> dict:
    return policy(allow("iam:CreateServiceSpecificCredential", resource, sid="CreateCred", **extra))


def test_create_service_specific_credential_for_admin_user_confirms():
    acct = account(
        snapshot(
            users={
                "alice": user(inline={"p": _create_credential(ADMIN_USER_ARN)}),
                "admin-user": user(inline={"admin": ADMIN_POLICY}),
            }
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "user:admin-user", "PE-CREATE-SERVICE-CREDENTIAL")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:CreateServiceSpecificCredential", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == ADMIN_USER_ARN
    assert edge.steps[0].decision.evidence[0].sid == "CreateCred"
    assert "scoped to the requested service" in edge.steps[1].description
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "user:admin-user", "PE-CREATE-SERVICE-CREDENTIAL")
    ]


def test_self_target_is_skipped():
    acct = account(
        snapshot(
            users={
                "admin-user": user(
                    inline={
                        "admin": ADMIN_POLICY,
                        "p": _create_credential(ADMIN_USER_ARN),
                    }
                )
            }
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_non_admin_target_is_skipped():
    acct = account(
        snapshot(
            users={
                "alice": user(inline={"p": _create_credential(READER_ARN)}),
                "reader-user": user(inline={"read": S3_ONLY}),
            }
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_action_scoped_to_other_user_blocks():
    acct = account(
        snapshot(
            users={
                "alice": user(inline={"p": _create_credential(READER_ARN)}),
                "admin-user": user(inline={"admin": ADMIN_POLICY}),
                "reader-user": user(inline={"read": S3_ONLY}),
            }
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_blocks():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": _create_credential(ADMIN_USER_ARN),
                        "deny": policy(deny("iam:CreateServiceSpecificCredential", "*")),
                    }
                ),
                "admin-user": user(inline={"admin": ADMIN_POLICY}),
            }
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_action_is_unconfirmed_without_context():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": _create_credential(
                            ADMIN_USER_ARN,
                            Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example123"}},
                        )
                    }
                ),
                "admin-user": user(inline={"admin": ADMIN_POLICY}),
            }
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst) for e in result.unconfirmed] == [("user:alice", "user:admin-user")]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
    ]

    context = {"aws:PrincipalOrgID": "o-example123"}
    confirmed = CreateServiceSpecificCredentialRule().evaluate(acct, context)
    assert [(e.src, e.dst) for e in confirmed.edges] == [("user:alice", "user:admin-user")]
    report = analyze_account(acct, context=context)
    assert [(f["source"], f["target"]) for f in report["findings"]] == [
        ("user:alice", "user:admin-user")
    ]
    assert report["context"] == context


def test_role_caller_confirms():
    acct = account(
        snapshot(
            roles={
                "ops-role": role(inline={"p": _create_credential(ADMIN_USER_ARN)}),
            },
            users={"admin-user": user(inline={"admin": ADMIN_POLICY})},
        )
    )
    result = CreateServiceSpecificCredentialRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [
        ("role:ops-role", "user:admin-user")
    ]
