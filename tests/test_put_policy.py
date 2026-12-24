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
from iam_pe.rules.put_policy import PutPolicyRule
from iam_pe.targets import ADMIN_EQUIVALENT

ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user"
GROUP_ARN = f"arn:aws:iam::{ACCOUNT_ID}:group"

READER = policy(allow("s3:GetObject", "arn:aws:s3:::ops-bucket/*", sid="ReadBucket"))


def _trust(*principal_arns: str, **extra):
    principal = principal_arns[0] if len(principal_arns) == 1 else list(principal_arns)
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole", **extra}
    return {"Version": "2012-10-17", "Statement": [statement]}


def test_put_user_policy_on_self_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:PutUserPolicy", f"{USER_ARN}/alice", sid="PutOnSelf"))}
                )
            }
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-PUT-POLICY")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:PutUserPolicy", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == f"{USER_ARN}/alice"
    assert edge.steps[0].decision.evidence[0].sid == "PutOnSelf"
    assert "inline:AdministratorAccess" in [
        evidence.policy for evidence in edge.steps[1].decision.evidence
    ]
    assert result.unconfirmed == []


def test_put_group_policy_on_empty_group_the_user_belongs_to():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:PutGroupPolicy", f"{GROUP_ARN}/developers", sid="PutOnGroup"))},
                    groups=["developers"],
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": []}},
        )
    )
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        ("user:bob", ADMIN_EQUIVALENT, "PE-PUT-POLICY", ["user:bob", ADMIN_EQUIVALENT])
    ]
    finding = report["findings"][0]
    assert finding["steps"][0]["action"] == "iam:PutGroupPolicy"
    assert finding["steps"][0]["resource"] == f"{GROUP_ARN}/developers"
    assert "group developers" in finding["steps"][1]["description"]


def test_wildcard_put_action_scoped_to_group_arn():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:Put*Policy", f"{GROUP_ARN}/developers"))},
                    groups=["developers"],
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": []}},
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", ADMIN_EQUIVALENT)]
    assert result.edges[0].steps[0].action == "iam:PutGroupPolicy"


def test_put_group_policy_for_group_caller_does_not_belong_to_is_not_an_escalation():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={"p": policy(allow("iam:PutGroupPolicy", f"{GROUP_ARN}/developers"))}
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": []}},
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_put_user_policy_on_another_user_is_not_an_escalation():
    acct = account(
        snapshot(
            users={
                "dave": user(inline={"p": policy(allow("iam:PutUserPolicy", f"{USER_ARN}/erin"))}),
                "erin": user(),
            }
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_put_role_policy_on_assumable_role():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role"),
                            allow("sts:AssumeRole", f"{ROLE_ARN}/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"{USER_ARN}/grace"),
                    inline={"reader": READER},
                )
            },
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:grace", ADMIN_EQUIVALENT)]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:PutRolePolicy",
        "*",
        "sts:AssumeRole",
        "sts:AssumeRole",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 4
    assert result.unconfirmed == []


def test_put_role_policy_on_own_role_arn():
    acct = account(
        snapshot(
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:root"),
                    inline={
                        "p": policy(allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role", sid="PutOnSelf")),
                        "reader": READER,
                    },
                )
            }
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:ops-role", ADMIN_EQUIVALENT)]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:PutRolePolicy", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]


def test_already_privileged_role_is_skipped_to_avoid_duplicate_finding():
    acct = account(
        snapshot(
            users={
                "kate": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/lambda-admin"),
                            allow("sts:AssumeRole", f"{ROLE_ARN}/lambda-admin"),
                        )
                    }
                )
            },
            roles={
                "lambda-admin": role(
                    trust=_trust(f"{USER_ARN}/kate"),
                    inline={"admin": ADMIN_POLICY},
                )
            },
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:kate", "role:lambda-admin", "PE-ASSUME-ROLE")
    ]


def test_explicit_deny_blocks_put():
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={
                        "allow": policy(allow("iam:PutUserPolicy", f"{USER_ARN}/frank")),
                        "deny": policy(deny("iam:PutUserPolicy", "*", sid="DenyPut")),
                    }
                )
            }
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_permission_boundary_blocks_post_write_admin():
    boundary = policy(allow(["iam:PutUserPolicy", "s3:GetObject"], "*", sid="BoundaryAllows"))
    acct = account(
        snapshot(
            users={
                "ivan": user(
                    inline={"p": policy(allow("iam:PutUserPolicy", "*"))},
                    boundary=boundary,
                )
            }
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_put_is_unconfirmed():
    conditional = {
        "Sid": "PutIfTeam",
        "Effect": "Allow",
        "Action": "iam:PutUserPolicy",
        "Resource": f"{USER_ARN}/judy",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(snapshot(users={"judy": user(inline={"p": policy(conditional)})}))
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:judy", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == ["UNKNOWN", "ALLOW"]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_conditional_trust_makes_role_candidate_unconfirmed():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role"),
                            allow("sts:AssumeRole", f"{ROLE_ARN}/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(
                        f"{USER_ARN}/grace",
                        Condition={"StringEquals": {"aws:PrincipalArn": f"{USER_ARN}/grace"}},
                    ),
                    inline={"reader": READER},
                )
            },
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:grace", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "ALLOW",
        "ALLOW",
        "ALLOW",
        "UNKNOWN",
    ]


def test_missing_identity_assume_blocks_role_candidate():
    acct = account(
        snapshot(
            users={"heidi": user(inline={"p": policy(allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role"))})},
            roles={
                "ops-role": role(
                    trust=_trust(f"{USER_ARN}/heidi"),
                    inline={"reader": READER},
                )
            },
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_trust_mismatch_blocks_role_candidate():
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role"),
                            allow("sts:AssumeRole", f"{ROLE_ARN}/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"{USER_ARN}/other"),
                    inline={"reader": READER},
                )
            },
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_role_boundary_blocks_post_write_admin_for_assumer():
    role_boundary = policy(allow(["iam:PutRolePolicy", "s3:GetObject"], "*", sid="BoundaryAllows"))
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role"),
                            allow("sts:AssumeRole", f"{ROLE_ARN}/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"{USER_ARN}/grace"),
                    inline={"reader": READER},
                    boundary=role_boundary,
                )
            },
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_confirmed_candidate_preferred_over_unconfirmed():
    conditional = {
        "Sid": "PutIfTeam",
        "Effect": "Allow",
        "Action": "iam:PutUserPolicy",
        "Resource": f"{USER_ARN}/alice",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "conditional": policy(conditional),
                        "group": policy(allow("iam:PutGroupPolicy", f"{GROUP_ARN}/developers")),
                    },
                    groups=["developers"],
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": []}},
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:alice", ADMIN_EQUIVALENT)]
    assert result.edges[0].steps[0].action == "iam:PutGroupPolicy"
    assert result.unconfirmed == []


def test_one_witness_per_source_prefers_user_self_put_first():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PutUserPolicy", f"{USER_ARN}/alice"),
                            allow("iam:PutGroupPolicy", f"{GROUP_ARN}/developers"),
                        )
                    },
                    groups=["developers"],
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": []}},
        )
    )
    result = PutPolicyRule().evaluate(acct)
    assert len(result.edges) == 1
    assert result.edges[0].steps[0].action == "iam:PutUserPolicy"
    assert len(analyze_account(acct)["findings"]) == 1


def test_role_to_role_assumption_via_put_policy():
    acct = account(
        snapshot(
            roles={
                "app-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:root"),
                    inline={
                        "p": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role"),
                            allow("sts:AssumeRole", f"{ROLE_ARN}/ops-role"),
                        )
                    },
                ),
                "ops-role": role(
                    trust=_trust(f"{ROLE_ARN}/app-role"),
                    inline={"reader": READER},
                ),
            }
        )
    )
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        (
            "role:app-role",
            ADMIN_EQUIVALENT,
            "PE-PUT-POLICY",
            ["role:app-role", ADMIN_EQUIVALENT],
        )
    ]
    steps = report["findings"][0]["steps"]
    assert [step["action"] for step in steps] == [
        "iam:PutRolePolicy",
        "*",
        "sts:AssumeRole",
        "sts:AssumeRole",
    ]
