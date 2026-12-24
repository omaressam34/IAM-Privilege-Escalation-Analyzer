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
from iam_pe.rules.create_policy_version import CreatePolicyVersionRule
from iam_pe.targets import ADMIN_EQUIVALENT

POLICY_ARN = f"arn:aws:iam::{ACCOUNT_ID}:policy"


def _trust(*principal_arns: str, **extra):
    principal = principal_arns[0] if len(principal_arns) == 1 else list(principal_arns)
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole", **extra}
    return {"Version": "2012-10-17", "Statement": [statement]}


def _dev_policy():
    return policy(allow("s3:GetObject", "arn:aws:s3:::example-bucket/*", sid="ReadBucket"))


def _ops_policy():
    return policy(allow("s3:GetObject", "arn:aws:s3:::ops-bucket/*", sid="ReadBucket"))


def test_direct_self_escalation_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/dev-policy", sid="CreateVersion"))},
                    managed=["dev-policy"],
                )
            },
            managed_policies={"dev-policy": _dev_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-CREATE-POLICY-VERSION")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:CreatePolicyVersion", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == f"{POLICY_ARN}/dev-policy"
    assert edge.steps[0].decision.evidence[0].sid == "CreateVersion"
    assert "managed:dev-policy (new default version)" in [
        evidence.policy for evidence in edge.steps[1].decision.evidence
    ]
    assert result.unconfirmed == []


def test_group_attachment_self_escalation():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", "*", sid="CreateAny"))},
                    groups=["developers"],
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": ["team-policy"]}},
            managed_policies={"team-policy": _dev_policy()},
        )
    )
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        ("user:bob", ADMIN_EQUIVALENT, "PE-CREATE-POLICY-VERSION", ["user:bob", ADMIN_EQUIVALENT])
    ]
    assert report["findings"][0]["steps"][0]["decision"] == "ALLOW"
    assert "through a group" in report["findings"][0]["steps"][1]["description"]


def test_policy_attached_only_to_another_user_is_not_an_escalation():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/other-policy"))}
                ),
                "erin": user(managed=["other-policy"]),
            },
            managed_policies={"other-policy": _dev_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_explicit_deny_on_create_policy_version_blocks_edge():
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={
                        "allow": policy(allow("iam:CreatePolicyVersion", "*")),
                        "deny": policy(deny("iam:CreatePolicyVersion", "*", sid="DenyVersioning")),
                    },
                    managed=["dev-policy"],
                )
            },
            managed_policies={"dev-policy": _dev_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_permission_boundary_blocks_post_modification_admin():
    boundary = policy(allow(["iam:CreatePolicyVersion", "s3:GetObject"], "*", sid="BoundaryAllows"))
    acct = account(
        snapshot(
            users={
                "ivan": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", "*"))},
                    managed=["dev-policy"],
                    boundary=boundary,
                )
            },
            managed_policies={"dev-policy": _dev_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_policy_attached_to_assumable_role():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/ops-policy"),
                            allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/grace"),
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:grace", ADMIN_EQUIVALENT)]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:CreatePolicyVersion", "*", "sts:AssumeRole", "sts:AssumeRole"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 4
    assert result.unconfirmed == []


def test_role_trust_mismatch_blocks_role_candidate():
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={
                        "p": policy(
                            allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/ops-policy"),
                            allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/other"),
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_missing_identity_assume_permission_blocks_role_candidate():
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/ops-policy"))}
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/heidi"),
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_boundary_on_role_blocks_role_candidate():
    readonly_boundary = policy(allow("s3:GetObject", "*", sid="BoundaryOnlyS3"))
    acct = account(
        snapshot(
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/grace"),
                    managed=["ops-policy"],
                    inline={"p": policy(allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/ops-policy"))},
                    boundary=readonly_boundary,
                )
            },
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow(
                                "sts:AssumeRole",
                                f"arn:aws:iam::{ACCOUNT_ID}:role/ops-role",
                            )
                        )
                    }
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    # The role's boundary denies iam:CreatePolicyVersion, so the role cannot self-escalate.
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_unresolved_condition_on_create_policy_version_is_unconfirmed():
    conditional = {
        "Sid": "CreateVersionIfTeam",
        "Effect": "Allow",
        "Action": "iam:CreatePolicyVersion",
        "Resource": f"{POLICY_ARN}/dev-policy",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={"judy": user(inline={"p": policy(conditional)}, managed=["dev-policy"])},
            managed_policies={"dev-policy": _dev_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:judy", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == ["UNKNOWN", "ALLOW"]

    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_conditional_trust_is_unconfirmed_for_role_candidate():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/ops-policy"),
                            allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-role"),
                        )
                    }
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(
                        f"arn:aws:iam::{ACCOUNT_ID}:user/grace",
                        Condition={"StringEquals": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_ID}:user/grace"}},
                    ),
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:grace", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "ALLOW",
        "ALLOW",
        "ALLOW",
        "UNKNOWN",
    ]


def test_role_self_escalation_and_assumer_chain():
    acct = account(
        snapshot(
            users={
                "kate": user(
                    inline={"p": policy(allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-role"))}
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/kate"),
                    inline={"p": policy(allow("iam:CreatePolicyVersion", f"{POLICY_ARN}/ops-policy"))},
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        ("role:ops-role", ADMIN_EQUIVALENT, "PE-CREATE-POLICY-VERSION", ["role:ops-role", ADMIN_EQUIVALENT]),
        (
            "user:kate",
            ADMIN_EQUIVALENT,
            "PE-ASSUME-ROLE",
            ["user:kate", "role:ops-role", ADMIN_EQUIVALENT],
        ),
    ]
    chained = report["findings"][1]
    assert [edge["rule"] for edge in chained["edges"]] == ["PE-ASSUME-ROLE", "PE-CREATE-POLICY-VERSION"]
    assert len(chained["steps"]) == 4  # 2 (AssumeRole) + 2 (CreatePolicyVersion)


def test_privileged_role_self_escalation_edge_is_not_a_finding():
    acct = account(
        snapshot(
            roles={
                "admin-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:root"),
                    inline={"admin": ADMIN_POLICY, "p": policy(allow("iam:CreatePolicyVersion", "*"))},
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _ops_policy()},
        )
    )
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["unconfirmed"] == []


def test_group_inline_policy_does_not_count_as_modifiable_managed_policy():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", "*"))},
                    groups=["developers"],
                )
            },
            groups={
                "developers": {
                    "inline_policies": {"team": policy(allow("s3:ListAllMyBuckets", "*"))},
                    "managed_policies": [],
                }
            },
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_one_witness_per_source_when_multiple_policies_are_exploitable():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:CreatePolicyVersion", "*"))},
                    managed=["alpha-policy", "beta-policy"],
                )
            },
            managed_policies={"alpha-policy": _dev_policy(), "beta-policy": _ops_policy()},
        )
    )
    result = CreatePolicyVersionRule().evaluate(acct)
    assert len(result.edges) == 1
    assert result.edges[0].steps[0].resource == f"{POLICY_ARN}/alpha-policy"
    report = analyze_account(acct)
    assert len(report["findings"]) == 1
