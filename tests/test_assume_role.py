from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    ADMIN_ROLE_ARN,
    account,
    allow,
    deny,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.rules.assume_role import AssumeRoleRule

# Role names match ADMIN_ROLE_ARN in factories.py.
DEPLOY_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/deploy-role"
ALICE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"


def _aws_trust(*principals: str, **extra):
    principal = principals[0] if len(principals) == 1 else list(principals)
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole", **extra}
    return {"Version": "2012-10-17", "Statement": [statement]}


def _public_trust():
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}],
    }


def test_single_hop_assume_edge():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN, sid="Assume"))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_aws_trust(ALICE_ARN))},
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "role:lambda-admin", "PE-ASSUME-ROLE")
    ]
    assert [step.decision.effect.value for step in result.edges[0].steps] == ["ALLOW", "ALLOW"]
    assert result.unconfirmed == []


def test_chain_produces_multi_hop_paths():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": policy(allow("sts:AssumeRole", DEPLOY_ROLE_ARN))})},
            roles={
                "deploy-role": role(
                    inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN))},
                    trust=_aws_trust(ALICE_ARN),
                ),
                "lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_aws_trust(DEPLOY_ROLE_ARN)),
            },
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert {(e.src, e.dst) for e in result.edges} == {
        ("user:alice", "role:deploy-role"),
        ("role:deploy-role", "role:lambda-admin"),
    }

    report = analyze_account(acct)
    paths = {(f["source"], f["target"], tuple(f["path"])) for f in report["findings"]}
    assert paths == {
        ("role:deploy-role", "role:lambda-admin", ("role:deploy-role", "role:lambda-admin")),
        ("user:alice", "role:lambda-admin", ("user:alice", "role:deploy-role", "role:lambda-admin")),
    }
    multi = next(f for f in report["findings"] if len(f["path"]) == 3)
    assert len(multi["edges"]) == 2
    assert len(multi["steps"]) == 4  # 2 edges x (identity allow + trust allow)
    assert all(step["decision"] == "ALLOW" for step in multi["steps"])


def test_trust_mismatch_blocks_edge():
    acct = account(
        snapshot(
            users={"bob": user(inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_aws_trust(ALICE_ARN))},
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_trust_without_identity_permission_blocks_edge():
    acct = account(
        snapshot(
            users={"grace": user(inline={"p": policy(allow("s3:GetObject", "arn:aws:s3:::docs/*"))})},
            roles={
                "lambda-admin": role(
                    inline={"admin": ADMIN_POLICY},
                    trust=_aws_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/grace"),
                )
            },
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_in_identity_blocks_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("sts:AssumeRole", ADMIN_ROLE_ARN),
                            deny("sts:AssumeRole", ADMIN_ROLE_ARN, sid="NoAssume"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_aws_trust(ALICE_ARN))},
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_trust_is_unconfirmed():
    trust = _aws_trust(
        f"arn:aws:iam::{ACCOUNT_ID}:user/carol",
        Condition={"StringEquals": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_ID}:user/carol"}},
    )
    acct = account(
        snapshot(
            users={"carol": user(inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=trust)},
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst) for e in result.unconfirmed] == [("user:carol", "role:lambda-admin")]
    assert result.unconfirmed[0].steps[1].decision.effect.value == "UNKNOWN"

    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_account_root_trust_edge():
    acct = account(
        snapshot(
            users={"frank": user(inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN))})},
            roles={
                "lambda-admin": role(
                    inline={"admin": ADMIN_POLICY},
                    trust=_aws_trust(f"arn:aws:iam::{ACCOUNT_ID}:root"),
                )
            },
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:frank", "role:lambda-admin")]


def test_public_trust_edge():
    acct = account(
        snapshot(
            users={"heidi": user(inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_public_trust())},
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:heidi", "role:lambda-admin")]


def test_role_caller_can_assume_when_trusted():
    acct = account(
        snapshot(
            roles={
                "app-role": role(inline={"p": policy(allow("sts:AssumeRole", ADMIN_ROLE_ARN))}),
                "lambda-admin": role(
                    inline={"admin": ADMIN_POLICY},
                    trust=_aws_trust(f"arn:aws:iam::{ACCOUNT_ID}:role/app-role"),
                ),
            }
        )
    )
    result = AssumeRoleRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:app-role", "role:lambda-admin")]
