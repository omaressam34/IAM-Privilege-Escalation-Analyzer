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
from iam_pe.rules.set_default_policy_version import SetDefaultPolicyVersionRule
from iam_pe.targets import ADMIN_EQUIVALENT

POLICY_ARN = f"arn:aws:iam::{ACCOUNT_ID}:policy"


def _trust(*principal_arns: str, **extra):
    principal = principal_arns[0] if len(principal_arns) == 1 else list(principal_arns)
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole", **extra}
    return {"Version": "2012-10-17", "Statement": [statement]}


def _readonly_policy():
    return policy(allow("s3:GetObject", "arn:aws:s3:::example-bucket/*", sid="ReadBucket"))


def _admin_version():
    return policy(allow("*", "*", sid="OldAdminVersion"))


def _versioned(version_id="v2", admin=None, default="v1"):
    versions = {"v1": _readonly_policy(), version_id: admin if admin is not None else _admin_version()}
    return {"default_version": default, "versions": versions}


def test_direct_self_escalation_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow(
                                "iam:SetDefaultPolicyVersion",
                                f"{POLICY_ARN}/dev-policy",
                                sid="SwitchDefaultVersion",
                            )
                        )
                    },
                    managed=["dev-policy"],
                )
            },
            managed_policies={"dev-policy": _versioned()},
        )
    )
    assert acct.managed_policies["dev-policy"].default_version == "v1"
    assert sorted(acct.managed_policies["dev-policy"].versions) == ["v1", "v2"]
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-SET-DEFAULT-POLICY-VERSION")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:SetDefaultPolicyVersion", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == f"{POLICY_ARN}/dev-policy"
    assert edge.steps[0].decision.evidence[0].sid == "SwitchDefaultVersion"
    assert "existing version v2" in edge.steps[0].description
    # The post-switch probe uses the non-default version's content, not a
    # newly synthesized admin document.
    assert [evidence.policy for evidence in edge.steps[1].decision.evidence] == ["managed:dev-policy"]
    assert edge.steps[1].decision.evidence[0].sid == "OldAdminVersion"
    assert result.unconfirmed == []


def test_group_attachment_self_escalation():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", "*", sid="SwitchAny"))},
                    groups=["developers"],
                )
            },
            groups={"developers": {"inline_policies": {}, "managed_policies": ["team-policy"]}},
            managed_policies={"team-policy": _versioned()},
        )
    )
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        ("user:bob", ADMIN_EQUIVALENT, "PE-SET-DEFAULT-POLICY-VERSION", ["user:bob", ADMIN_EQUIVALENT])
    ]
    assert report["findings"][0]["steps"][0]["decision"] == "ALLOW"
    assert "through a group" in report["findings"][0]["steps"][1]["description"]


def test_policy_attached_only_to_another_user_is_not_an_escalation():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={
                        "p": policy(allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/other-policy"))
                    }
                ),
                "erin": user(managed=["other-policy"]),
            },
            managed_policies={"other-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_explicit_deny_on_set_default_policy_version_blocks_edge():
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={
                        "allow": policy(allow("iam:SetDefaultPolicyVersion", "*")),
                        "deny": policy(deny("iam:SetDefaultPolicyVersion", "*", sid="DenyVersionSwitch")),
                    },
                    managed=["dev-policy"],
                )
            },
            managed_policies={"dev-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_permission_boundary_blocks_post_switch_admin():
    boundary = policy(allow(["iam:SetDefaultPolicyVersion", "s3:GetObject"], "*", sid="BoundaryAllows"))
    acct = account(
        snapshot(
            users={
                "ivan": user(
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", "*"))},
                    managed=["dev-policy"],
                    boundary=boundary,
                )
            },
            managed_policies={"dev-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_no_non_default_admin_version_blocks_edge():
    non_admin_v2 = policy(
        allow(["s3:GetObject", "s3:ListBucket"], "arn:aws:s3:::example-bucket*", sid="ReadAndList")
    )
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", "*"))},
                    managed=["dev-policy"],
                )
            },
            managed_policies={"dev-policy": _versioned(admin=non_admin_v2)},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_single_document_policy_has_no_non_default_version():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", "*"))},
                    managed=["dev-policy"],
                )
            },
            managed_policies={"dev-policy": _readonly_policy()},
        )
    )
    assert acct.managed_policies["dev-policy"].default_version == "v1"
    assert list(acct.managed_policies["dev-policy"].versions) == ["v1"]
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_default_marked_as_admin_version_is_used_by_attachment():
    # Sanity check: the wrapper's default_version selects the operative doc.
    acct = account(
        snapshot(
            users={"alice": user(managed=["dev-policy"])},
            managed_policies={
                "dev-policy": {"default_version": "v2", "versions": {"v1": _readonly_policy(), "v2": _admin_version()}}
            },
        )
    )
    assert analyze_account(acct)["findings"] == []
    assert acct.principals["user:alice"].managed_policies["dev-policy"].raw["Statement"][0]["Sid"] == "OldAdminVersion"


def test_unresolved_condition_on_set_default_is_unconfirmed():
    conditional = {
        "Sid": "SwitchIfTeam",
        "Effect": "Allow",
        "Action": "iam:SetDefaultPolicyVersion",
        "Resource": f"{POLICY_ARN}/dev-policy",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={"judy": user(inline={"p": policy(conditional)}, managed=["dev-policy"])},
            managed_policies={"dev-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:judy", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == ["UNKNOWN", "ALLOW"]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_policy_attached_to_assumable_role():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/ops-policy"),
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
            managed_policies={"ops-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:grace", ADMIN_EQUIVALENT)]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:SetDefaultPolicyVersion", "*", "sts:AssumeRole", "sts:AssumeRole"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 4
    assert result.unconfirmed == []


def test_role_trust_mismatch_blocks_role_candidate():
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={
                        "p": policy(
                            allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/ops-policy"),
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
            managed_policies={"ops-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_missing_identity_assume_permission_blocks_role_candidate():
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/ops-policy"))}
                )
            },
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/heidi"),
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_role_boundary_blocks_role_candidate():
    readonly_boundary = policy(allow("s3:GetObject", "*", sid="BoundaryOnlyS3"))
    acct = account(
        snapshot(
            roles={
                "ops-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:user/grace"),
                    managed=["ops-policy"],
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/ops-policy"))},
                    boundary=readonly_boundary,
                )
            },
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("sts:AssumeRole", f"arn:aws:iam::{ACCOUNT_ID}:role/ops-role")
                        )
                    }
                )
            },
            managed_policies={"ops-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_trust_is_unconfirmed_for_role_candidate():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "p": policy(
                            allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/ops-policy"),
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
            managed_policies={"ops-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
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
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/ops-policy"))},
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _versioned()},
        )
    )
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        ("role:ops-role", ADMIN_EQUIVALENT, "PE-SET-DEFAULT-POLICY-VERSION", ["role:ops-role", ADMIN_EQUIVALENT]),
        (
            "user:kate",
            ADMIN_EQUIVALENT,
            "PE-ASSUME-ROLE",
            ["user:kate", "role:ops-role", ADMIN_EQUIVALENT],
        ),
    ]
    chained = report["findings"][1]
    assert [edge["rule"] for edge in chained["edges"]] == ["PE-ASSUME-ROLE", "PE-SET-DEFAULT-POLICY-VERSION"]
    assert len(chained["steps"]) == 4  # 2 (AssumeRole) + 2 (SetDefaultPolicyVersion)


def test_privileged_role_self_escalation_edge_is_not_a_finding():
    acct = account(
        snapshot(
            roles={
                "admin-role": role(
                    trust=_trust(f"arn:aws:iam::{ACCOUNT_ID}:root"),
                    inline={
                        "admin": ADMIN_POLICY,
                        "p": policy(allow("iam:SetDefaultPolicyVersion", "*")),
                    },
                    managed=["ops-policy"],
                )
            },
            managed_policies={"ops-policy": _versioned()},
        )
    )
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["unconfirmed"] == []


def test_one_witness_per_source_when_multiple_policies_are_exploitable():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:SetDefaultPolicyVersion", "*"))},
                    managed=["alpha-policy", "beta-policy"],
                )
            },
            managed_policies={"alpha-policy": _versioned(), "beta-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert len(result.edges) == 1
    assert result.edges[0].steps[0].resource == f"{POLICY_ARN}/alpha-policy"
    report = analyze_account(acct)
    assert len(report["findings"]) == 1


def test_confirmable_version_is_preferred_over_conditional_candidate():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow(
                                "iam:SetDefaultPolicyVersion",
                                f"{POLICY_ARN}/alpha-policy",
                                Condition={"StringEquals": {"aws:PrincipalTag/team": "platform"}},
                            ),
                            allow("iam:SetDefaultPolicyVersion", f"{POLICY_ARN}/beta-policy"),
                        )
                    },
                    managed=["alpha-policy", "beta-policy"],
                )
            },
            managed_policies={"alpha-policy": _versioned(), "beta-policy": _versioned()},
        )
    )
    result = SetDefaultPolicyVersionRule().evaluate(acct)
    assert [(e.src, e.steps[0].resource) for e in result.edges] == [
        ("user:alice", f"{POLICY_ARN}/beta-policy")
    ]
    assert result.unconfirmed == []


@pytest.mark.parametrize(
    ("managed_policies", "message"),
    [
        (
            {"p": {"default_version": "v1", "versions": {}}},
            "'versions' must be a non-empty object",
        ),
        (
            {"p": {"default_version": "v9", "versions": {"v1": _readonly_policy()}}},
            "default_version 'v9' is not in 'versions'",
        ),
        (
            {"p": {"versions": {"v1": _readonly_policy()}}},
            "'default_version' must be a non-empty string",
        ),
        (
            {"p": {"default_version": "v1", "versions": {"v1": _readonly_policy()}, "Statement": []}},
            "versioned managed policy cannot also have 'Statement'",
        ),
        (
            {"p": {"default_version": "v1", "versions": {"v1": "not-a-document"}}},
            "policy document must be a JSON object",
        ),
    ],
)
def test_malformed_versioned_managed_policy_is_rejected(managed_policies, message):
    with pytest.raises(SnapshotError, match=message):
        account(snapshot(managed_policies=managed_policies))
