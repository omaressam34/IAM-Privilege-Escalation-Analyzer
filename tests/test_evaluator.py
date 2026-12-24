from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    ADMIN_ROLE_ARN,
    EC2_TRUST,
    LAMBDA_TRUST,
    account,
    allow,
    deny,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.evaluator import Effect, evaluate, principal_can_assume, service_can_assume
from iam_pe.matching import arn_account
from iam_pe.targets import is_privileged


def _alice(**kwargs):
    acct = account(snapshot(users={"alice": user(**kwargs)}))
    return acct, acct.principals["user:alice"]


def test_inline_allow_records_evidence():
    acct, alice = _alice(inline={"p": policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*", sid="Read"))})
    decision = evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::bucket/key.txt")
    assert decision.effect is Effect.ALLOW
    assert decision.allowed
    assert [(e.policy, e.sid, e.statement_index) for e in decision.evidence] == [
        ("inline:user:alice:p", "Read", 0)
    ]


def test_unmatched_action_is_implicit_deny():
    acct, alice = _alice(inline={"p": policy(allow("s3:GetObject", "*"))})
    decision = evaluate(acct, alice, "s3:PutObject", "arn:aws:s3:::bucket/key")
    assert decision.effect is Effect.DENY
    assert not decision.allowed
    assert "implicit" in decision.reason


def test_resource_scope_is_respected():
    acct, alice = _alice(inline={"p": policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*"))})
    assert evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::bucket/key").effect is Effect.ALLOW
    assert evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::other/key").effect is Effect.DENY


def test_explicit_deny_overrides_allow_across_policies():
    acct, alice = _alice(
        inline={
            "allow": policy(allow("iam:PassRole", ADMIN_ROLE_ARN, sid="Pass")),
            "guardrail": policy(deny("iam:PassRole", ADMIN_ROLE_ARN, sid="NoPass")),
        }
    )
    decision = evaluate(acct, alice, "iam:PassRole", ADMIN_ROLE_ARN)
    assert decision.effect is Effect.DENY
    assert "explicit deny" in decision.reason
    assert [e.policy for e in decision.evidence] == ["inline:user:alice:guardrail"]


def test_wildcard_actions_and_case_insensitivity():
    acct, alice = _alice(inline={"p": policy(allow("IAM:pass*", "*"))})
    assert evaluate(acct, alice, "iam:PassRole", ADMIN_ROLE_ARN).effect is Effect.ALLOW
    assert evaluate(acct, alice, "iam:CreateUser", "*").effect is Effect.DENY
    assert evaluate(acct, alice, "s3:GetObject", "*").effect is Effect.DENY


def test_star_action_matches_any_action():
    acct, alice = _alice(inline={"p": policy(allow("iam:*", "*"))})
    assert evaluate(acct, alice, "iam:CreateUser", "*").effect is Effect.ALLOW
    assert evaluate(acct, alice, "s3:GetObject", "*").effect is Effect.DENY


def test_not_action_allow():
    statement = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
    acct, alice = _alice(inline={"p": policy(statement)})
    assert evaluate(acct, alice, "s3:ListBucket", "arn:aws:s3:::b").effect is Effect.ALLOW
    assert evaluate(acct, alice, "iam:CreateUser", "*").effect is Effect.DENY


def test_not_resource():
    statement = {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secret/*"}
    acct, alice = _alice(inline={"p": policy(statement)})
    assert evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::public/x").effect is Effect.ALLOW
    assert evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::secret/x").effect is Effect.DENY


def test_group_and_managed_policies_contribute():
    acct = account(
        snapshot(
            users={"alice": user(managed=["readonly"], groups=["devs"])},
            groups={"devs": {"inline_policies": {"g": policy(allow("ec2:DescribeInstances", "*", sid="Describe"))}}},
            managed_policies={"readonly": policy(allow("s3:ListAllMyBuckets", "*", sid="List"))},
        )
    )
    alice = acct.principals["user:alice"]
    from_group = evaluate(acct, alice, "ec2:DescribeInstances", "*")
    from_managed = evaluate(acct, alice, "s3:ListAllMyBuckets", "*")
    assert from_group.effect is Effect.ALLOW
    assert from_group.evidence[0].policy == "inline:group:devs:g"
    assert from_managed.effect is Effect.ALLOW
    assert from_managed.evidence[0].policy == "managed:readonly"


def test_permission_boundary_filters_allows():
    boundary = policy(allow("s3:GetObject", "arn:aws:s3:::bucket/*"))
    acct, alice = _alice(inline={"p": policy(allow("s3:*", "*"))}, boundary=boundary)
    assert evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::bucket/key").effect is Effect.ALLOW
    blocked = evaluate(acct, alice, "s3:PutObject", "arn:aws:s3:::bucket/key")
    assert blocked.effect is Effect.DENY
    assert "permission boundary" in blocked.reason


def test_permission_boundary_explicit_deny_wins():
    acct, alice = _alice(
        inline={"p": policy(allow("s3:*", "*"))},
        boundary=policy(deny("s3:DeleteObject", "*", sid="NoDelete")),
    )
    decision = evaluate(acct, alice, "s3:DeleteObject", "arn:aws:s3:::bucket/key")
    assert decision.effect is Effect.DENY
    assert "permission boundary" in decision.reason


def test_any_condition_is_unknown_not_allowed():
    statement = allow("s3:GetObject", "*", Condition={"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}})
    acct, alice = _alice(inline={"p": policy(statement)})
    decision = evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::bucket/key")
    assert decision.effect is Effect.UNKNOWN
    assert not decision.allowed
    assert "StringEquals" in decision.evidence[0].detail


def test_definite_allow_with_unresolved_deny_is_unknown():
    statements = [
        allow("s3:GetObject", "*", sid="Allow"),
        deny("s3:GetObject", "*", sid="MaybeDeny", Condition={"Bool": {"aws:SecureTransport": "false"}}),
    ]
    acct, alice = _alice(inline={"p": policy(*statements)})
    decision = evaluate(acct, alice, "s3:GetObject", "arn:aws:s3:::bucket/key")
    assert decision.effect is Effect.UNKNOWN


def test_service_can_assume():
    conditional_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT_ID}},
            }
        ],
    }
    acct = account(
        snapshot(
            roles={
                "admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST),
                "ec2-only": role(trust=EC2_TRUST),
                "no-trust": {"inline_policies": {}},
                "conditional": role(trust=conditional_trust),
            }
        )
    )
    assert service_can_assume(acct, acct.principals["role:admin"], "lambda.amazonaws.com").effect is Effect.ALLOW
    assert service_can_assume(acct, acct.principals["role:ec2-only"], "lambda.amazonaws.com").effect is Effect.DENY
    assert service_can_assume(acct, acct.principals["role:no-trust"], "lambda.amazonaws.com").effect is Effect.DENY
    assert service_can_assume(acct, acct.principals["role:conditional"], "lambda.amazonaws.com").effect is Effect.UNKNOWN


def test_service_can_assume_explicit_deny():
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"},
            {"Effect": "Deny", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"},
        ],
    }
    acct = account(snapshot(roles={"r": role(trust=trust)}))
    assert service_can_assume(acct, acct.principals["role:r"], "lambda.amazonaws.com").effect is Effect.DENY


def test_service_can_assume_wildcard_principal():
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}],
    }
    acct = account(snapshot(roles={"r": role(trust=trust)}))
    assert service_can_assume(acct, acct.principals["role:r"], "lambda.amazonaws.com").effect is Effect.ALLOW


ALICE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user/alice"
APP_ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role/app-role"


def _aws_trust(principal, **extra):
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole", **extra}
    return {"Version": "2012-10-17", "Statement": [statement]}


def _assume_fixture(trust):
    acct = account(
        snapshot(
            users={"alice": user()},
            roles={
                "app-role": {"inline_policies": {}},
                "target": {"trust_policy": trust, "inline_policies": {}},
            },
        )
    )
    return acct, acct.principals["role:target"], acct.principals["user:alice"], acct.principals["role:app-role"]


def test_principal_can_assume_exact_arn():
    acct, target, alice, _ = _assume_fixture(_aws_trust(ALICE_ARN))
    assert principal_can_assume(acct, target, alice).effect is Effect.ALLOW
    assert principal_can_assume(acct, target, alice).evidence[0].policy == "trust:role:target"


def test_principal_can_assume_wrong_arn_denied():
    acct, target, alice, _ = _assume_fixture(_aws_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/bob"))
    decision = principal_can_assume(acct, target, alice)
    assert decision.effect is Effect.DENY
    assert "no trust statement allows" in decision.reason


def test_principal_can_assume_supported_principal_forms():
    forms = [
        "*",
        ACCOUNT_ID,
        f"arn:aws:iam::{ACCOUNT_ID}:root",
        [f"arn:aws:iam::999999999999:user/other", ALICE_ARN],
        [f"arn:aws:iam::999999999999:root", f"arn:aws:iam::{ACCOUNT_ID}:root"],
    ]
    for form in forms:
        if form == "*":
            trust = {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRole"}],
            }
        else:
            trust = _aws_trust(form)
        acct, target, alice, _ = _assume_fixture(trust)
        assert principal_can_assume(acct, target, alice).effect is Effect.ALLOW, form


def test_principal_can_assume_rejects_other_account_and_service_principal():
    for principal in (
        f"arn:aws:iam::999999999999:root",
        "999999999999",
        f"arn:aws:iam::999999999999:user/alice",
    ):
        acct, target, alice, _ = _assume_fixture(_aws_trust(principal))
        assert principal_can_assume(acct, target, alice).effect is Effect.DENY, principal

    service_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    acct, target, alice, _ = _assume_fixture(service_trust)
    assert principal_can_assume(acct, target, alice).effect is Effect.DENY


def test_principal_can_assume_role_caller():
    acct, target, _, app_role = _assume_fixture(_aws_trust(APP_ROLE_ARN))
    assert principal_can_assume(acct, target, app_role).effect is Effect.ALLOW


def test_principal_can_assume_deny_and_condition():
    deny_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": ALICE_ARN}, "Action": "sts:AssumeRole"},
            {"Effect": "Deny", "Principal": {"AWS": ALICE_ARN}, "Action": "sts:AssumeRole"},
        ],
    }
    acct, target, alice, _ = _assume_fixture(deny_trust)
    assert principal_can_assume(acct, target, alice).effect is Effect.DENY

    acct, target, alice, _ = _assume_fixture(
        _aws_trust(ALICE_ARN, Condition={"StringEquals": {"aws:PrincipalArn": ALICE_ARN}})
    )
    assert principal_can_assume(acct, target, alice).effect is Effect.UNKNOWN


def test_arn_account():
    assert arn_account("arn:aws:iam::111122223333:user/alice") == "111122223333"
    assert arn_account("not-an-arn") is None


def test_is_privileged_slice_definition():
    acct = account(
        snapshot(
            roles={
                "admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST),
                "readonly": role(inline={"read": policy(allow("s3:GetObject", "*"))}, trust=LAMBDA_TRUST),
                "bounded": role(
                    inline={"admin": ADMIN_POLICY},
                    trust=LAMBDA_TRUST,
                    boundary=policy(allow("s3:GetObject", "*")),
                ),
            }
        )
    )
    assert is_privileged(acct, acct.principals["role:admin"]) is True
    assert is_privileged(acct, acct.principals["role:readonly"]) is False
    assert is_privileged(acct, acct.principals["role:bounded"]) is False
