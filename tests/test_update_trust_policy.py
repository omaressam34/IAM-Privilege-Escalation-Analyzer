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
from iam_pe.rules.update_trust_policy import UpdateTrustPolicyRule

ROLE_ARN = f"arn:aws:iam::{ACCOUNT_ID}:role"
ADMIN_ROLE_ARN = f"{ROLE_ARN}/admin-role"
OTHER_ACCOUNT = "999988887777"

ADMIN_INLINE = policy(allow("*", "*", sid="FullAccess"))
READER = policy(allow("s3:GetObject", "arn:aws:s3:::ops-bucket/*", sid="ReadBucket"))


def _trust(principal_arn, **extra):
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": principal_arn},
        "Action": "sts:AssumeRole",
        **extra,
    }
    return {"Version": "2012-10-17", "Statement": [statement]}


TRUST_OTHER = _trust(f"arn:aws:iam::{OTHER_ACCOUNT}:root", Sid="OtherAccount")
TRUST_ROOT = _trust(f"arn:aws:iam::{ACCOUNT_ID}:root", Sid="AccountRoot")


def _rewrite_and_assume(role_name):
    return policy(
        allow(
            ["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
            f"{ROLE_ARN}/{role_name}",
            sid="RewriteTrustAndAssume",
        )
    )


def test_self_rewrite_trust_grants_admin_role():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _rewrite_and_assume("admin-role")})},
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "role:admin-role", "PE-UPDATE-TRUST-POLICY")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "iam:UpdateAssumeRolePolicy",
        "sts:AssumeRole",
        "sts:AssumeRole",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW", "ALLOW", "ALLOW"]
    assert edge.steps[0].resource == ADMIN_ROLE_ARN
    assert edge.steps[0].decision.evidence[0].sid == "RewriteTrustAndAssume"
    assert edge.steps[1].decision.evidence[0].sid == "RewriteTrustAndAssume"
    assert edge.steps[2].decision.evidence == ()
    assert "rewritten trust policy" in edge.steps[2].decision.reason
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert (finding["source"], finding["target"], finding["rule"]) == (
        "user:alice",
        "role:admin-role",
        "PE-UPDATE-TRUST-POLICY",
    )
    assert finding["path"] == ["user:alice", "role:admin-role"]
    assert len(finding["steps"]) == 3
    assert report["unconfirmed"] == []


def test_missing_sts_assume_role_permission_produces_no_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow(
                                "iam:UpdateAssumeRolePolicy",
                                ADMIN_ROLE_ARN,
                                sid="RewriteTrust",
                            )
                        )
                    }
                )
            },
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_on_assume_role_produces_no_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": _rewrite_and_assume("admin-role"),
                        "deny": policy(deny("sts:AssumeRole", "*", sid="DenyAssume")),
                    }
                )
            },
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_on_update_assume_role_policy_produces_no_edge():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": _rewrite_and_assume("admin-role"),
                        "deny": policy(deny("iam:UpdateAssumeRolePolicy", "*", sid="DenyUpdate")),
                    }
                )
            },
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_update_assume_role_policy_is_unconfirmed():
    conditional_update = {
        "Sid": "RewriteIfTeam",
        "Effect": "Allow",
        "Action": "iam:UpdateAssumeRolePolicy",
        "Resource": ADMIN_ROLE_ARN,
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            conditional_update,
                            allow("sts:AssumeRole", ADMIN_ROLE_ARN, sid="AssumeAdmin"),
                        )
                    }
                )
            },
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert [(u.src, u.dst, u.rule_id) for u in result.unconfirmed] == [
        ("user:alice", "role:admin-role", "PE-UPDATE-TRUST-POLICY")
    ]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
        "ALLOW",
    ]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_conditional_assume_role_is_unconfirmed():
    conditional_assume = {
        "Sid": "AssumeIfTeam",
        "Effect": "Allow",
        "Action": "sts:AssumeRole",
        "Resource": ADMIN_ROLE_ARN,
        "Condition": {"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    }
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow(
                                "iam:UpdateAssumeRolePolicy",
                                ADMIN_ROLE_ARN,
                                sid="RewriteTrust",
                            ),
                            conditional_assume,
                        )
                    }
                )
            },
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert len(result.unconfirmed) == 1
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "ALLOW",
        "UNKNOWN",
        "ALLOW",
    ]


def test_already_trusted_role_is_skipped_in_favor_of_assume_role():
    acct = account(
        snapshot(
            users={"carol": user(inline={"p": _rewrite_and_assume("admin-role")})},
            roles={"admin-role": role(trust=TRUST_ROOT, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:carol", "role:admin-role", "PE-ASSUME-ROLE")
    ]


def test_conditional_existing_trust_is_not_skipped():
    conditional_trust = _trust(
        f"arn:aws:iam::{ACCOUNT_ID}:root",
        Condition={"StringEquals": {"aws:PrincipalTag/team": "platform"}},
    )
    acct = account(
        snapshot(
            users={"carol": user(inline={"p": _rewrite_and_assume("admin-role")})},
            roles={"admin-role": role(trust=conditional_trust, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:carol", "role:admin-role")]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:carol", "role:admin-role", "PE-UPDATE-TRUST-POLICY")
    ]
    # PE-ASSUME-ROLE cannot confirm the conditional trust, so it stays unconfirmed.
    assert [(u["source"], u["target"], u["rule"]) for u in report["unconfirmed"]] == [
        ("user:carol", "role:admin-role", "PE-ASSUME-ROLE")
    ]


def test_chain_through_non_privileged_role_that_self_escalates():
    acct = account(
        snapshot(
            users={"bob": user(inline={"p": _rewrite_and_assume("ops-role")})},
            roles={
                "ops-role": role(
                    trust=TRUST_OTHER,
                    inline={
                        "put-self": policy(
                            allow("iam:PutRolePolicy", f"{ROLE_ARN}/ops-role", sid="PutSelfPolicy")
                        )
                    },
                )
            },
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", "role:ops-role")]
    findings = {(f["source"], f["target"]): f for f in analyze_account(acct)["findings"]}
    assert set(findings) == {
        ("role:ops-role", "admin-equivalent"),
        ("user:bob", "admin-equivalent"),
    }
    bob_finding = findings[("user:bob", "admin-equivalent")]
    assert bob_finding["rule"] == "PE-UPDATE-TRUST-POLICY"
    assert bob_finding["path"] == ["user:bob", "role:ops-role", "admin-equivalent"]
    assert [edge["rule"] for edge in bob_finding["edges"]] == [
        "PE-UPDATE-TRUST-POLICY",
        "PE-PUT-POLICY",
    ]
    assert len(bob_finding["steps"]) == 5


def test_role_caller_rewrites_other_role_trust():
    acct = account(
        snapshot(
            roles={
                "ops-role": role(trust=TRUST_OTHER, inline={"p": _rewrite_and_assume("admin-role")}),
                "admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE}),
            }
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    # admin-role also allows everything on itself, including rewriting ops-role's trust;
    # it is a privileged source, so only the ops-role caller yields a finding.
    assert [(e.src, e.dst) for e in result.edges] == [
        ("role:admin-role", "role:ops-role"),
        ("role:ops-role", "role:admin-role"),
    ]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("role:ops-role", "role:admin-role", "PE-UPDATE-TRUST-POLICY")
    ]


def test_non_admin_target_role_emits_edge_without_finding():
    acct = account(
        snapshot(
            users={"dave": user(inline={"p": _rewrite_and_assume("readonly-role")})},
            roles={"readonly-role": role(trust=TRUST_OTHER, inline={"reader": READER})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:dave", "role:readonly-role")]
    assert analyze_account(acct)["findings"] == []


def test_permission_boundary_blocking_assume_role_prevents_edge():
    acct = account(
        snapshot(
            users={
                "erin": user(
                    inline={"p": _rewrite_and_assume("admin-role")},
                    boundary=policy(
                        allow("iam:UpdateAssumeRolePolicy", "*", sid="BoundaryUpdateTrustOnly")
                    ),
                )
            },
            roles={"admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE})},
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_assume_allow_scoped_to_other_role_prevents_edge():
    admin_role_arn = f"{ROLE_ARN}/admin-role"
    other_role_arn = f"{ROLE_ARN}/other-role"
    acct = account(
        snapshot(
            users={
                "frank": user(
                    inline={
                        "p": policy(
                            allow(
                                "iam:UpdateAssumeRolePolicy",
                                admin_role_arn,
                                sid="RewriteAdminTrust",
                            ),
                            allow("sts:AssumeRole", other_role_arn, sid="AssumeOtherRole"),
                        )
                    }
                )
            },
            roles={
                "admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE}),
                "other-role": role(trust=TRUST_ROOT, inline={"reader": READER}),
            },
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_self_target_is_skipped():
    acct = account(
        snapshot(
            roles={
                "ops-role": role(trust=TRUST_ROOT, inline={"p": _rewrite_and_assume("ops-role")})
            }
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_wildcard_actions_emit_edge_for_each_role():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": policy(allow(["iam:UpdateAssumeRole*", "sts:Assume*"], "*", sid="Wild"))}
                )
            },
            roles={
                "alpha-reader": role(trust=TRUST_OTHER, inline={"reader": READER}),
                "admin-role": role(trust=TRUST_OTHER, inline={"admin-full": ADMIN_INLINE}),
            },
        )
    )
    result = UpdateTrustPolicyRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [
        ("role:admin-role", "role:alpha-reader"),
        ("user:alice", "role:admin-role"),
        ("user:alice", "role:alpha-reader"),
    ]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "role:admin-role", "PE-UPDATE-TRUST-POLICY")
    ]
