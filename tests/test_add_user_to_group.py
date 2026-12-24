from factories import (
    ACCOUNT_ID,
    account,
    allow,
    deny,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.rules.add_user_to_group import AddUserToGroupRule
from iam_pe.targets import ADMIN_EQUIVALENT

GROUP_ARN = f"arn:aws:iam::{ACCOUNT_ID}:group"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role"
USER_ARN = f"arn:aws:iam::{ACCOUNT_ID}:user"

ADMIN_INLINE = policy(allow("*", "*", sid="FullAccess"))
READER = policy(allow("s3:GetObject", "arn:aws:s3:::ops-bucket/*", sid="ReadBucket"))


def test_add_self_to_group_with_inline_admin_policy():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins", sid="AddToAdmins"))}
                )
            },
            groups={"admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", ADMIN_EQUIVALENT, "PE-ADD-USER-TO-GROUP")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:AddUserToGroup", "*"]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW"]
    assert edge.steps[0].resource == f"{GROUP_ARN}/admins"
    assert edge.steps[0].decision.evidence[0].sid == "AddToAdmins"
    assert [evidence.policy for evidence in edge.steps[1].decision.evidence] == [
        "inline:group:admins:admin-full"
    ]
    assert result.unconfirmed == []


def test_group_with_managed_admin_policy_and_no_members():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/ops", sid="AddToOps"))}
                )
            },
            groups={"ops": {"inline_policies": {}, "managed_policies": ["ops-admin"]}},
            managed_policies={"ops-admin": ADMIN_INLINE},
        )
    )
    # Group policies are retained independently of members.
    assert list(acct.groups["ops"].policies) == ["ops-admin"]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"], f["path"]) for f in report["findings"]] == [
        ("user:bob", ADMIN_EQUIVALENT, "PE-ADD-USER-TO-GROUP", ["user:bob", ADMIN_EQUIVALENT])
    ]
    finding = report["findings"][0]
    assert finding["steps"][1]["evidence"][0]["policy"] == "managed:ops-admin"


def test_group_membership_retained_for_group_without_policies():
    acct = account(
        snapshot(
            users={"bob": user(groups=["empty"])},
            groups={"empty": {"inline_policies": {}, "managed_policies": []}},
        )
    )
    assert acct.principals["user:bob"].groups == ("empty",)
    assert acct.groups["empty"].policies == {}


def test_group_caller_already_belongs_to_is_skipped_even_with_conditional_admin_policy():
    conditional_admin = policy(
        allow("*", "*", sid="FullIfTeam", Condition={"StringEquals": {"aws:PrincipalTag/team": "platform"}})
    )
    acct = account(
        snapshot(
            users={
                "erin": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins"))},
                    groups=["admins"],
                )
            },
            groups={"admins": {"inline_policies": {"admin": conditional_admin}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_already_privileged_member_of_admin_group_is_not_a_finding():
    acct = account(
        snapshot(
            users={
                "erin": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins"))},
                    groups=["admins"],
                )
            },
            groups={"admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []}},
        )
    )
    assert AddUserToGroupRule().evaluate(acct).edges == []
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["unconfirmed"] == []


def test_non_admin_group_produces_no_edge():
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/developers"))}
                )
            },
            groups={"developers": {"inline_policies": {"reader": READER}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_non_admin_group_does_not_block_admin_group():
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", "*", sid="AddAnyGroup"))}
                )
            },
            groups={
                "alpha": {"inline_policies": {"reader": READER}, "managed_policies": []},
                "zeta": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []},
            },
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:frank", ADMIN_EQUIVALENT)]
    assert result.edges[0].steps[0].resource == f"{GROUP_ARN}/zeta"


def test_one_witness_per_source_when_multiple_admin_groups_match():
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={"p": policy(allow("iam:AddUser*", "*", sid="AddAnyGroup"))}
                )
            },
            groups={
                "alpha": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []},
                "beta": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []},
            },
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert len(result.edges) == 1
    assert result.edges[0].steps[0].resource == f"{GROUP_ARN}/alpha"
    assert len(analyze_account(acct)["findings"]) == 1


def test_explicit_deny_blocks_add_user_to_group():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "allow": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins")),
                        "deny": policy(deny("iam:AddUserToGroup", "*", sid="DenyAdd")),
                    }
                )
            },
            groups={"admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_permission_boundary_blocks_post_addition_admin():
    boundary = policy(allow(["iam:AddUserToGroup", "s3:GetObject"], "*", sid="BoundaryAllows"))
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", "*"))},
                    boundary=boundary,
                )
            },
            groups={"admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_inside_group_policies_blocks_post_addition_admin():
    group_policy = policy(
        allow("*", "*", sid="GroupAllow"),
        deny("*", "*", sid="GroupDeny"),
    )
    acct = account(
        snapshot(
            users={
                "heidi": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins"))}
                )
            },
            groups={"admins": {"inline_policies": {"policy": group_policy}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_add_user_to_group_is_unconfirmed():
    conditional = {
        "Sid": "AddIfTeam",
        "Effect": "Allow",
        "Action": "iam:AddUserToGroup",
        "Resource": f"{GROUP_ARN}/admins",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={"ivan": user(inline={"p": policy(conditional)})},
            groups={"admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:ivan", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == ["UNKNOWN", "ALLOW"]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_conditional_group_admin_policy_is_unconfirmed():
    conditional_admin = {
        "Sid": "FullIfTeam",
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={
                "ivan": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins"))}
                )
            },
            groups={"admins": {"inline_policies": {"admin": policy(conditional_admin)}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst) for u in result.unconfirmed] == [("user:ivan", ADMIN_EQUIVALENT)]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == ["ALLOW", "UNKNOWN"]


def test_role_caller_is_not_a_candidate():
    acct = account(
        snapshot(
            roles={
                "ops-role": role(
                    trust={"Version": "2012-10-17", "Statement": [
                        {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"}, "Action": "sts:AssumeRole"}
                    ]},
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins"))},
                )
            },
            groups={"admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []}},
        )
    )
    result = AddUserToGroupRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_existing_membership_in_another_group_is_kept_in_post_probe():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow("iam:AddUserToGroup", f"{GROUP_ARN}/admins"))},
                    groups=["developers"],
                )
            },
            groups={
                "developers": {"inline_policies": {"reader": READER}, "managed_policies": []},
                "admins": {"inline_policies": {"admin-full": ADMIN_INLINE}, "managed_policies": []},
            },
        )
    )
    report = analyze_account(acct)
    finding = report["findings"][0]
    assert finding["source"] == "user:alice"
    # Post-addition evidence includes the existing group's policy and the new group's admin policy.
    evidence_policies = {ev["policy"] for ev in finding["steps"][1]["evidence"]}
    assert "inline:group:admins:admin-full" in evidence_policies
