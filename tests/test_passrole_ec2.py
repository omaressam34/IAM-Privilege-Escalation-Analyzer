from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    ADMIN_ROLE_ARN,
    EC2_TRUST,
    LAMBDA_TRUST,
    READONLY_ROLE_ARN,
    account,
    allow,
    deny,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.rules.passrole_ec2 import PassRoleEc2Rule

# Role names match ADMIN_ROLE_ARN / READONLY_ROLE_ARN in factories.py.
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role"
INSTANCE_ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:instance/*"
AMI_ARN = f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:image/ami-0123456789abcdef0"


def test_wildcard_ec2_actions_produce_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN, sid="Pass"),
                            allow("ec2:*", "*", sid="Ec2"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "role:lambda-admin", "PE-PASSROLE-EC2")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:PassRole",
        "ec2:RunInstances",
        "sts:AssumeRole",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 3
    assert edge.steps[1].resource == INSTANCE_ARN
    assert edge.steps[0].decision.evidence[0].sid == "Pass"
    assert edge.steps[2].decision.evidence[0].policy == "trust:role:lambda-admin"
    assert edge.steps[2].decision.evidence[0].sid is None
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "role:lambda-admin", "PE-PASSROLE-EC2")
    ]


def test_run_instances_scoped_to_instance_resources_confirms_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", INSTANCE_ARN, sid="RunInstances"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:alice", "role:lambda-admin")]


def test_run_instances_scoped_to_ami_only_blocks_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", AMI_ARN, sid="RunOnlyThisAmi"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_missing_run_instances_blocks_chain():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": policy(allow("iam:PassRole", ADMIN_ROLE_ARN))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_missing_passrole_blocks_chain():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": policy(allow("ec2:RunInstances", "*"))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_untrusted_role_blocks_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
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
                            allow("ec2:RunInstances", "*"),
                        )
                    }
                )
            },
            roles={
                "lambda-readonly": role(
                    inline={"read": policy(allow("s3:GetObject", "*"))}, trust=EC2_TRUST
                )
            },
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_passrole_scoped_to_other_role_blocks_chain():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", READONLY_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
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
                            allow("ec2:RunInstances", "*", sid="Ec2"),
                            allow("*", "*", sid="All"),
                        )
                    },
                    trust=EC2_TRUST,
                )
            }
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_on_run_instances_blocks_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "allow": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        ),
                        "deny": policy(deny("ec2:RunInstances", "*", sid="DenyRunInstances")),
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_on_passrole_blocks_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "allow": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        ),
                        "deny": policy(deny("iam:PassRole", "*", sid="DenyPassRole")),
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_permission_boundary_blocking_run_instances_blocks_chain():
    acct = account(
        snapshot(
            users={
                "erin": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        )
                    },
                    boundary=policy(allow("iam:PassRole", "*", sid="BoundaryPassRoleOnly")),
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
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
            users={
                "dave": user(
                    inline={"p": policy(conditional_passrole, allow("ec2:RunInstances", "*"))}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst, e.rule_id) for e in result.unconfirmed] == [
        ("user:dave", "role:lambda-admin", "PE-PASSROLE-EC2")
    ]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
        "ALLOW",
    ]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_passed_to_service_condition_stays_unconfirmed():
    conditional_passrole = allow(
        "iam:PassRole",
        ADMIN_ROLE_ARN,
        sid="PassOnlyToEc2",
        Condition={"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}},
    )
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={"p": policy(conditional_passrole, allow("ec2:RunInstances", "*"))}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert len(result.unconfirmed) == 1
    assert result.unconfirmed[0].steps[0].decision.effect.value == "UNKNOWN"


def test_unknown_trust_condition_produces_unconfirmed():
    conditional_trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT_ID}},
            }
        ],
    }
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=conditional_trust)},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert len(result.unconfirmed) == 1
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "ALLOW",
        "ALLOW",
        "UNKNOWN",
    ]


def test_role_caller_produces_edge():
    acct = account(
        snapshot(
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
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ec2:RunInstances", "*"),
                        )
                    },
                ),
                "lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST),
            }
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:ops-role", "role:lambda-admin")]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("role:ops-role", "role:lambda-admin", "PE-PASSROLE-EC2")
    ]


def _ec2_chain_policy(*extra_actions):
    statements = [
        allow("iam:PassRole", ADMIN_ROLE_ARN, sid="PassRole"),
        allow("ec2:RunInstances", "*", sid="RunInstances"),
    ]
    for action in extra_actions:
        statements.append(allow(action, "*", sid=action))
    return policy(*statements)


def test_existing_instance_profile_requires_only_passrole_runinstances_and_trust():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _ec2_chain_policy()})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
            instance_profiles={"admin-profile": "lambda-admin"},
        )
    )
    assert acct.instance_profiles_present is True
    assert acct.instance_profiles["admin-profile"].arn == (
        f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/admin-profile"
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:alice", "role:lambda-admin")]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:PassRole",
        "ec2:RunInstances",
        "sts:AssumeRole",
    ]
    assert "existing instance profile admin-profile" in edge.steps[0].description


def test_instance_profile_dict_form_is_supported():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _ec2_chain_policy()})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
            instance_profiles={"admin-profile": {"role": "lambda-admin"}},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:alice", "role:lambda-admin")]


def test_strict_empty_instance_profiles_requires_create_and_add_role():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": _ec2_chain_policy(
                            "iam:CreateInstanceProfile", "iam:AddRoleToInstanceProfile"
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
            instance_profiles={},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:alice", "role:lambda-admin")]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:CreateInstanceProfile",
        "iam:AddRoleToInstanceProfile",
        "iam:PassRole",
        "ec2:RunInstances",
        "sts:AssumeRole",
    ]
    profile_arn = f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/*"
    assert edge.steps[0].resource == profile_arn
    assert edge.steps[1].resource == profile_arn
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 5


def test_strict_missing_profile_without_create_permissions_blocks_chain():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _ec2_chain_policy()})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
            instance_profiles={},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_strict_missing_profile_missing_add_role_permission_blocks_chain():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _ec2_chain_policy("iam:CreateInstanceProfile")}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
            instance_profiles={},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_profile_for_another_role_does_not_satisfy_strict_check():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _ec2_chain_policy()})},
            roles={
                "lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST),
                "other-role": role(inline={"read": policy(allow("s3:GetObject", "*"))}),
            },
            instance_profiles={"other-profile": "other-role"},
        )
    )
    result = PassRoleEc2Rule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
