from iam_pe.trust import TRUST_REPORT_SCHEMA, analyze_trust
from iam_pe.trust import render_trust_json, render_trust_text

from factories import ACCOUNT_ID, ADMIN_POLICY, account, snapshot

FOREIGN_ACCOUNT = "999988887777"
FOREIGN_ROOT = f"arn:aws:iam::{FOREIGN_ACCOUNT}:root"


def trust_policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def assume(principal, **extra):
    return {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **extra}


def analyze_single(statements, *, name="test-role", trust=None):
    data = snapshot(
        roles={
            name: {
                "inline_policies": {"admin-full": ADMIN_POLICY},
                "trust_policy": trust if trust is not None else trust_policy(*statements),
                "managed_policies": [],
            }
        }
    )
    report = analyze_trust(account(data))
    assert report["schema"] == TRUST_REPORT_SCHEMA
    assert report["summary"]["roles"] == 1
    return report, report["roles"][0]


def test_public_star_principal():
    report, role = analyze_single([assume("*")])
    assert role["role"] == "role:test-role"
    assert role["exposure"] == "public"
    assert role["external"] is True
    assert role["restrictions"] == []
    assert role["advisories"] == []
    assert report["summary"]["external"] == 1
    assert report["summary"]["public"] == 1


def test_public_aws_star_principal():
    _, role = analyze_single([assume({"AWS": "*"})])
    assert role["exposure"] == "public"


def test_public_condition_on_external_id_is_still_public():
    _, role = analyze_single(
        [assume("*", Condition={"StringEquals": {"sts:ExternalId": "shared-secret"}})]
    )
    assert role["exposure"] == "public"
    assert role["restrictions"] == ["sts:ExternalId=shared-secret"]
    assert role["advisories"] == []


def test_public_with_secure_transport_only_is_still_public():
    _, role = analyze_single([assume("*", Condition={"Bool": {"aws:SecureTransport": "true"}})])
    assert role["exposure"] == "public"
    assert role["restrictions"] == ["aws:SecureTransport=true"]


def test_org_guarded_wildcard():
    report, role = analyze_single(
        [assume("*", Condition={"StringEquals": {"aws:PrincipalOrgID": "o-example123"}})]
    )
    assert role["exposure"] == "guarded"
    assert role["external"] is True
    assert role["restrictions"] == ["aws:PrincipalOrgID=o-example123"]
    assert role["advisories"] == []
    assert report["summary"]["guarded"] == 1


def test_source_account_guarded_wildcard():
    _, role = analyze_single(
        [assume("*", Condition={"StringEquals": {"aws:SourceAccount": ACCOUNT_ID}})]
    )
    assert role["exposure"] == "guarded"
    assert role["restrictions"] == [f"aws:SourceAccount={ACCOUNT_ID}"]


def test_foreign_account_root():
    _, role = analyze_single([assume({"AWS": FOREIGN_ROOT})])
    assert role["exposure"] == "cross_account_specific"
    assert role["advisories"] == ["cross_account_without_external_id"]


def test_foreign_account_id():
    _, role = analyze_single([assume({"AWS": FOREIGN_ACCOUNT})])
    assert role["exposure"] == "cross_account_specific"
    assert role["advisories"] == ["cross_account_without_external_id"]


def test_foreign_specific_principal():
    _, role = analyze_single([assume({"AWS": f"arn:aws:iam::{FOREIGN_ACCOUNT}:role/deployer"})])
    assert role["exposure"] == "cross_account_specific"
    assert role["advisories"] == ["cross_account_without_external_id"]


def test_cross_account_with_external_id_clears_advisory():
    _, role = analyze_single(
        [assume({"AWS": FOREIGN_ROOT}, Condition={"StringEquals": {"sts:ExternalId": "vendor-123"}})]
    )
    assert role["exposure"] == "cross_account_specific"
    assert role["restrictions"] == ["sts:ExternalId=vendor-123"]
    assert role["advisories"] == []


def test_wildcard_principal_arn_condition_with_foreign_root():
    _, role = analyze_single(
        [
            assume(
                {"AWS": FOREIGN_ROOT},
                Condition={"StringLike": {"aws:PrincipalArn": f"arn:aws:iam::{FOREIGN_ACCOUNT}:role/ci-*"}},
            )
        ]
    )
    assert role["exposure"] == "cross_account_wildcard"
    assert role["restrictions"] == [f"aws:PrincipalArn=arn:aws:iam::{FOREIGN_ACCOUNT}:role/ci-*"]
    assert role["advisories"] == ["cross_account_without_external_id", "wildcard_principal_arn_condition"]


def test_wildcard_arn_across_accounts_with_star_principal():
    _, role = analyze_single(
        [assume("*", Condition={"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:root"}})]
    )
    assert role["exposure"] == "cross_account_wildcard"
    assert role["advisories"] == ["cross_account_without_external_id", "wildcard_principal_arn_condition"]


def test_exact_foreign_arn_condition_is_specific():
    target = f"arn:aws:iam::{FOREIGN_ACCOUNT}:role/deployer"
    _, role = analyze_single(
        [assume("*", Condition={"StringEquals": {"aws:PrincipalArn": target}})]
    )
    assert role["exposure"] == "cross_account_specific"
    assert role["restrictions"] == [f"aws:PrincipalArn={target}"]
    assert role["advisories"] == ["cross_account_without_external_id"]


def test_star_principal_narrowed_to_own_account_is_same_account():
    own_role = f"arn:aws:iam::{ACCOUNT_ID}:role/app"
    _, role = analyze_single(
        [assume("*", Condition={"StringEquals": {"aws:PrincipalArn": own_role}})]
    )
    assert role["exposure"] == "same_account"
    assert role["advisories"] == []


def test_wildcard_arn_within_own_account_is_same_account():
    _, role = analyze_single(
        [assume("*", Condition={"StringLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT_ID}:role/app-*"}})]
    )
    assert role["exposure"] == "same_account"
    assert role["advisories"] == ["wildcard_principal_arn_condition"]


def test_principal_account_condition():
    _, role = analyze_single([assume("*", Condition={"StringEquals": {"aws:PrincipalAccount": FOREIGN_ACCOUNT}})])
    assert role["exposure"] == "cross_account_specific"
    assert role["restrictions"] == [f"aws:PrincipalAccount={FOREIGN_ACCOUNT}"]

    _, own = analyze_single([assume("*", Condition={"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}})])
    assert own["exposure"] == "same_account"


def test_own_account_root_is_same_account():
    report, role = analyze_single([assume({"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"})])
    assert role["exposure"] == "same_account"
    assert role["external"] is False
    assert role["advisories"] == []
    assert report["summary"]["external"] == 0
    assert report["summary"]["same_account"] == 1


def test_own_account_specific_arn_is_same_account():
    _, role = analyze_single([assume({"AWS": f"arn:aws:iam::{ACCOUNT_ID}:user/alice"})])
    assert role["exposure"] == "same_account"


def test_service_only_trust_without_source_conditions():
    report, role = analyze_single([assume({"Service": "events.amazonaws.com"})])
    assert role["exposure"] == "none"
    assert role["external"] is False
    assert role["services"] == ["events.amazonaws.com"]
    assert role["advisories"] == ["service_trust_without_source_conditions"]
    assert report["summary"]["none"] == 1
    assert report["summary"]["external"] == 0


def test_service_trust_with_source_account():
    _, role = analyze_single(
        [assume({"Service": "events.amazonaws.com"}, Condition={"StringEquals": {"aws:SourceAccount": ACCOUNT_ID}})]
    )
    assert role["exposure"] == "none"
    assert role["restrictions"] == [f"aws:SourceAccount={ACCOUNT_ID}"]
    assert role["advisories"] == []


def test_service_trust_with_source_arn():
    source = f"arn:aws:events:us-east-1:{ACCOUNT_ID}:rule/my-rule"
    _, role = analyze_single(
        [assume({"Service": "events.amazonaws.com"}, Condition={"ArnLike": {"aws:SourceArn": source}})]
    )
    assert role["restrictions"] == [f"aws:SourceArn={source}"]
    assert role["advisories"] == []


def test_no_trust_policy_is_none():
    data = snapshot(
        roles={
            "no-trust": {"inline_policies": {"admin-full": ADMIN_POLICY}, "trust_policy": None, "managed_policies": []}
        }
    )
    role = analyze_trust(account(data))["roles"][0]
    assert role["exposure"] == "none"
    assert role["statements"] == []


def test_trust_without_assume_role_action_is_none():
    _, role = analyze_single(
        [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:TagSession",
            }
        ]
    )
    assert role["exposure"] == "none"


def test_unsupported_condition_key_is_unknown():
    _, role = analyze_single(
        [assume("*", Condition={"StringEquals": {"aws:ResourceTag/team": "platform"}})]
    )
    assert role["exposure"] == "unknown"
    assert role["external"] is False
    assert any("aws:ResourceTag/team" in reason for reason in role["statements"][0]["reasons"])


def test_unsupported_condition_operator_is_unknown():
    _, role = analyze_single(
        [assume("*", Condition={"ForAnyValue:StringEquals": {"aws:PrincipalArn": "arn:aws:iam::*:root"}})]
    )
    assert role["exposure"] == "unknown"


def test_negated_condition_on_principal_is_unknown():
    _, role = analyze_single(
        [assume("*", Condition={"StringNotEquals": {"aws:PrincipalAccount": FOREIGN_ACCOUNT}})]
    )
    assert role["exposure"] == "unknown"


def test_federated_principal_is_unknown():
    _, role = analyze_single(
        [
            assume({"Federated": f"arn:aws:iam::{ACCOUNT_ID}:saml-provider/example"})
        ]
    )
    assert role["exposure"] == "unknown"


def test_not_principal_is_unknown():
    statement = {
        "Effect": "Allow",
        "NotPrincipal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
        "Action": "sts:AssumeRole",
    }
    _, role = analyze_single([statement])
    assert role["exposure"] == "unknown"
    assert "NotPrincipal" in role["statements"][0]["reasons"][0]


def test_wildcard_inside_principal_arn_is_unknown():
    _, role = analyze_single([assume({"AWS": f"arn:aws:iam::{FOREIGN_ACCOUNT}:role/*"})])
    assert role["exposure"] == "unknown"


def test_mixed_principal_entries_take_worst_exposure():
    _, role = analyze_single(
        [assume({"AWS": [f"arn:aws:iam::{ACCOUNT_ID}:root", FOREIGN_ROOT]})]
    )
    assert role["exposure"] == "cross_account_specific"
    assert role["advisories"] == ["cross_account_without_external_id"]


def test_multiple_statements_take_worst_and_union_restrictions():
    _, role = analyze_single(
        [
            assume({"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"}, Sid="Own"),
            assume(
                {"AWS": FOREIGN_ROOT},
                Sid="Partner",
                Condition={"StringEquals": {"sts:ExternalId": "vendor-123"}},
            ),
            assume({"AWS": "*"}, Sid="Anyone"),
        ]
    )
    assert role["exposure"] == "public"
    assert role["restrictions"] == ["sts:ExternalId=vendor-123"]
    assert [s["exposure"] for s in role["statements"]] == ["same_account", "cross_account_specific", "public"]
    assert role["statements"][1]["sid"] == "Partner"


def test_cross_account_allow_with_deny_still_reported_as_cross_account():
    # Documented limitation: Deny statements are not netted against exposure classes.
    _, role = analyze_single(
        [
            assume({"AWS": FOREIGN_ROOT}),
            {
                "Effect": "Deny",
                "Principal": {"AWS": FOREIGN_ROOT},
                "Action": "sts:AssumeRole",
            },
        ]
    )
    assert role["exposure"] == "cross_account_specific"
    assert len(role["statements"]) == 1  # only the Allow statement is assessed


def test_roles_sorted_by_exposure_severity():
    data = snapshot(
        roles={
            "own": {
                "inline_policies": {},
                "trust_policy": trust_policy(assume({"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"})),
                "managed_policies": [],
            },
            "open": {"inline_policies": {}, "trust_policy": trust_policy(assume("*")), "managed_policies": []},
            "partner": {
                "inline_policies": {},
                "trust_policy": trust_policy(assume({"AWS": FOREIGN_ROOT})),
                "managed_policies": [],
            },
        }
    )
    report = analyze_trust(account(data))
    assert [r["role"] for r in report["roles"]] == ["role:open", "role:partner", "role:own"]
    assert report["summary"]["roles"] == 3
    assert report["summary"]["external"] == 2


def test_text_and_json_renderers():
    report, _ = analyze_single(
        [assume({"AWS": FOREIGN_ROOT})],
        trust=trust_policy(assume({"AWS": FOREIGN_ROOT})),
    )
    text = render_trust_text(report)
    assert "Scenario: test-scenario" in text
    assert "Role: role:test-role" in text
    assert "exposure: cross_account_specific" in text
    assert "advisories: cross_account_without_external_id" in text
    assert "statement[0] -> cross_account_specific" in text
    parsed = render_trust_json(report)
    assert '"schema": "iam-pe.trust.report/v1"' in parsed
