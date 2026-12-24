from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    ADMIN_ROLE_ARN,
    EC2_TRUST,
    LAMBDA_TRUST,
    READONLY_ROLE_ARN,
    account,
    allow,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.rules.passrole_lambda import PassRoleLambdaRule

# Role names match ADMIN_ROLE_ARN / READONLY_ROLE_ARN in factories.py.


def test_wildcard_lambda_actions_produce_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN, sid="Pass"),
                            allow("lambda:*", "*", sid="Lambda"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
        )
    )
    result = PassRoleLambdaRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "role:lambda-admin", "PE-PASSROLE-LAMBDA")
    ]
    assert [step.decision.effect.value for step in result.edges[0].steps] == ["ALLOW"] * 4
    assert result.unconfirmed == []


def test_missing_invoke_function_blocks_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:PassRole", ADMIN_ROLE_ARN), allow("lambda:CreateFunction", "*"))}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
        )
    )
    result = PassRoleLambdaRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_untrusted_role_blocks_chain():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": policy(allow("iam:PassRole", ADMIN_ROLE_ARN), allow("lambda:*", "*"))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleLambdaRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_unprivileged_target_role_is_ignored():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", READONLY_ROLE_ARN),
                            allow("lambda:*", "*"),
                        )
                    }
                )
            },
            roles={"lambda-readonly": role(inline={"read": policy(allow("s3:GetObject", "*"))}, trust=LAMBDA_TRUST)},
        )
    )
    result = PassRoleLambdaRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_self_passrole_is_not_an_edge():
    acct = account(
        snapshot(
            roles={
                "lambda-admin": role(
                    inline={
                        "self": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN, sid="SelfPass"),
                            allow("lambda:*", "*", sid="Lambda"),
                            allow("*", "*", sid="All"),
                        )
                    },
                    trust=LAMBDA_TRUST,
                )
            }
        )
    )
    result = PassRoleLambdaRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_unknown_condition_produces_unconfirmed_not_confirmed():
    conditional_passrole = allow(
        "iam:PassRole",
        ADMIN_ROLE_ARN,
        sid="PassIf",
        Condition={"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}},
    )
    acct = account(
        snapshot(
            users={"dave": user(inline={"p": policy(conditional_passrole, allow("lambda:*", "*", sid="Lambda"))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
        )
    )
    result = PassRoleLambdaRule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst) for e in result.unconfirmed] == [("user:dave", "role:lambda-admin")]
    assert result.unconfirmed[0].steps[0].decision.effect.value == "UNKNOWN"

    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}
    assert report["unconfirmed"][0]["steps"][0]["decision"] == "UNKNOWN"
