import pytest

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
from iam_pe.loader import SnapshotError, parse_snapshot
from iam_pe.rules.update_function_code import UpdateFunctionCodeRule

# Role names match ADMIN_ROLE_ARN / READONLY_ROLE_ARN in factories.py.
FUNCTION_PREFIX = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function"
REPORTS_ARN = f"{FUNCTION_PREFIX}:reports"
OTHER_ARN = f"{FUNCTION_PREFIX}:other"
ROLE_PREFIX = f"arn:aws:iam::{ACCOUNT_ID}:role"


def _update_and_invoke(function_arn):
    return policy(
        allow("lambda:UpdateFunctionCode", function_arn, sid="UpdateFunctionCode"),
        allow("lambda:InvokeFunction", function_arn, sid="InvokeFunction"),
    )


def test_update_code_and_invoke_on_admin_function_produces_edge():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _update_and_invoke(REPORTS_ARN)})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "role:lambda-admin", "PE-UPDATE-FUNCTION-CODE")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "lambda:UpdateFunctionCode",
        "lambda:InvokeFunction",
        "sts:AssumeRole",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 3
    assert edge.steps[0].resource == REPORTS_ARN
    assert edge.steps[0].decision.evidence[0].sid == "UpdateFunctionCode"
    assert edge.steps[1].decision.evidence[0].sid == "InvokeFunction"
    assert edge.steps[2].decision.evidence[0].policy == "trust:role:lambda-admin"
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "role:lambda-admin", "PE-UPDATE-FUNCTION-CODE")
    ]
    assert report["findings"][0]["path"] == ["user:alice", "role:lambda-admin"]
    assert report["unconfirmed"] == []


def test_wildcard_function_arn_confirms():
    acct = account(
        snapshot(
            users={"bob": user(inline={"p": _update_and_invoke(f"{FUNCTION_PREFIX}:*")})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", "role:lambda-admin")]
    assert result.edges[0].steps[0].resource == REPORTS_ARN


def test_wildcard_lambda_actions_confirm():
    acct = account(
        snapshot(
            users={"bob": user(inline={"p": policy(allow("lambda:*", "*", sid="LambdaAll"))})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:bob", "role:lambda-admin")]


def test_missing_invoke_function_blocks_chain():
    acct = account(
        snapshot(
            users={
                "carol": user(
                    inline={
                        "p": policy(
                            allow("lambda:UpdateFunctionCode", REPORTS_ARN, sid="UpdateFunctionCode")
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_missing_update_function_code_blocks_chain():
    acct = account(
        snapshot(
            users={
                "dave": user(
                    inline={
                        "p": policy(allow("lambda:InvokeFunction", REPORTS_ARN, sid="InvokeFunction"))
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_untrusted_role_blocks_chain():
    acct = account(
        snapshot(
            users={"judy": user(inline={"p": _update_and_invoke(REPORTS_ARN)})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=EC2_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_unprivileged_target_role_is_ignored():
    acct = account(
        snapshot(
            users={"judy": user(inline={"p": _update_and_invoke(REPORTS_ARN)})},
            roles={
                "lambda-readonly": role(
                    inline={"read": policy(allow("s3:GetObject", "*"))}, trust=LAMBDA_TRUST
                )
            },
            functions={"reports": {"role": "lambda-readonly"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_on_update_function_code_blocks_chain():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "allow": _update_and_invoke(REPORTS_ARN),
                        "deny": policy(deny("lambda:UpdateFunctionCode", "*", sid="DenyUpdate")),
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_explicit_deny_on_invoke_function_blocks_chain():
    acct = account(
        snapshot(
            users={
                "grace": user(
                    inline={
                        "allow": _update_and_invoke(REPORTS_ARN),
                        "deny": policy(deny("lambda:InvokeFunction", "*", sid="DenyInvoke")),
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_unknown_condition_on_update_produces_unconfirmed():
    conditional_update = allow(
        "lambda:UpdateFunctionCode",
        REPORTS_ARN,
        sid="UpdateIf",
        Condition={"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}},
    )
    acct = account(
        snapshot(
            users={
                "ivan": user(
                    inline={
                        "p": policy(
                            conditional_update,
                            allow("lambda:InvokeFunction", REPORTS_ARN, sid="InvokeFunction"),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert [(e.src, e.dst, e.rule_id) for e in result.unconfirmed] == [
        ("user:ivan", "role:lambda-admin", "PE-UPDATE-FUNCTION-CODE")
    ]
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "UNKNOWN",
        "ALLOW",
        "ALLOW",
    ]
    report = analyze_account(acct)
    assert report["findings"] == []
    assert report["summary"] == {"findings": 0, "unconfirmed": 1}


def test_unknown_trust_condition_produces_unconfirmed():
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
            users={"judy": user(inline={"p": _update_and_invoke(REPORTS_ARN)})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=conditional_trust)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert len(result.unconfirmed) == 1
    assert [step.decision.effect.value for step in result.unconfirmed[0].steps] == [
        "ALLOW",
        "ALLOW",
        "UNKNOWN",
    ]


def test_permission_boundary_blocking_invoke_blocks_chain():
    acct = account(
        snapshot(
            users={
                "erin": user(
                    inline={"p": _update_and_invoke(REPORTS_ARN)},
                    boundary=policy(allow("lambda:UpdateFunctionCode", "*", sid="BoundaryUpdateOnly")),
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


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
                    inline={"p": _update_and_invoke(REPORTS_ARN)},
                ),
                "lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST),
            },
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("role:ops-role", "role:lambda-admin")]
    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("role:ops-role", "role:lambda-admin", "PE-UPDATE-FUNCTION-CODE")
    ]


def test_permissions_on_other_function_do_not_apply():
    acct = account(
        snapshot(
            users={"frank": user(inline={"p": _update_and_invoke(OTHER_ARN)})},
            roles={
                "lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST),
                "lambda-readonly": role(
                    inline={"read": policy(allow("s3:GetObject", "*"))}, trust=LAMBDA_TRUST
                ),
            },
            functions={
                "reports": {"role": "lambda-admin"},
                "other": {"role": "lambda-readonly"},
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_multiple_functions_same_role_one_witness_sorted_by_name():
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": _update_and_invoke(f"{FUNCTION_PREFIX}:*")})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={
                "z-fn": {"role": "lambda-admin"},
                "a-fn": {"role": "lambda-admin"},
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert len(result.edges) == 1
    assert result.edges[0].steps[0].resource == f"{FUNCTION_PREFIX}:a-fn"
    assert len(analyze_account(acct)["findings"]) == 1


def test_denied_first_function_falls_through_to_next():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "allow": _update_and_invoke(f"{FUNCTION_PREFIX}:*"),
                        "deny": policy(
                            deny("lambda:UpdateFunctionCode", f"{FUNCTION_PREFIX}:a-fn", sid="DenyA")
                        ),
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={
                "a-fn": {"role": "lambda-admin"},
                "z-fn": {"role": "lambda-admin"},
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert len(result.edges) == 1
    assert result.edges[0].steps[0].resource == f"{FUNCTION_PREFIX}:z-fn"


def test_self_function_role_is_skipped():
    acct = account(
        snapshot(
            roles={
                "lambda-admin": role(
                    inline={"p": policy(allow("lambda:*", "*", sid="LambdaAll"))},
                    trust=LAMBDA_TRUST,
                )
            },
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
    assert analyze_account(acct)["findings"] == []


def test_passrole_scoped_to_other_role_does_not_confirm_function_role():
    acct = account(
        snapshot(
            users={
                "bob": user(
                    inline={
                        "p": _update_and_invoke(f"{FUNCTION_PREFIX}:other")
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


# --- Loader: optional ``functions`` section ---


def test_loader_retains_functions():
    acct = account(
        snapshot(
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={"reports": {"role": "lambda-admin"}},
        )
    )
    function = acct.functions["reports"]
    assert function.name == "reports"
    assert function.arn == REPORTS_ARN
    assert function.role_id == "role:lambda-admin"


def test_loader_defaults_functions_to_empty():
    acct = account(snapshot(users={"alice": user()}))
    assert acct.functions == {}


def test_loader_rejects_unknown_function_role():
    with pytest.raises(SnapshotError, match="unknown role"):
        parse_snapshot(
            snapshot(
                roles={"lambda-admin": role()},
                functions={"reports": {"role": "missing-role"}},
            )
        )


def test_loader_rejects_function_role_that_is_a_user():
    with pytest.raises(SnapshotError, match="unknown role"):
        parse_snapshot(
            snapshot(
                users={"alice": user()},
                functions={"reports": {"role": "alice"}},
            )
        )


def test_loader_rejects_function_without_role():
    with pytest.raises(SnapshotError, match="'role' must be a non-empty string"):
        parse_snapshot(snapshot(functions={"reports": {}}))


def test_loader_rejects_non_object_functions():
    data = snapshot()
    data["functions"] = [{"role": "lambda-admin"}]
    with pytest.raises(SnapshotError, match="'functions' must be an object"):
        parse_snapshot(data)


def test_loader_rejects_function_entry_not_object():
    with pytest.raises(SnapshotError, match="must be an object"):
        parse_snapshot(snapshot(functions={"reports": "lambda-admin"}))


def test_update_code_only_with_existing_trigger_confirms():
    acct = account(
        snapshot(
            users={
                "carol": user(
                    inline={
                        "p": policy(
                            allow("lambda:UpdateFunctionCode", REPORTS_ARN, sid="UpdateFunctionCode")
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={
                "reports": {
                    "role": "lambda-admin",
                    "triggers": ["events:rule/nightly", "s3:bucket/notifications"],
                }
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:carol", "role:lambda-admin", "PE-UPDATE-FUNCTION-CODE")
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == [
        "lambda:UpdateFunctionCode",
        "lambda:InvokeFunction",
        "sts:AssumeRole",
    ]
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * 3
    invoke_step = edge.steps[1]
    assert invoke_step.decision.evidence == ()
    assert "events:rule/nightly" in invoke_step.decision.reason
    assert "events:rule/nightly" in invoke_step.description
    assert result.unconfirmed == []


def test_trigger_runs_code_even_when_caller_cannot_invoke():
    acct = account(
        snapshot(
            users={
                "carol": user(
                    inline={
                        "p": policy(
                            allow("lambda:UpdateFunctionCode", REPORTS_ARN),
                            deny("lambda:InvokeFunction", REPORTS_ARN),
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={
                "reports": {"role": "lambda-admin", "triggers": ["events:rule/nightly"]}
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:carol", "role:lambda-admin")]


def test_explicit_deny_on_update_blocks_trigger_chain():
    acct = account(
        snapshot(
            users={
                "carol": user(
                    inline={
                        "deny": policy(deny("lambda:UpdateFunctionCode", REPORTS_ARN))
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={
                "reports": {"role": "lambda-admin", "triggers": ["events:rule/nightly"]}
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_triggered_function_is_selected_over_uninvokable_function():
    acct = account(
        snapshot(
            users={
                "carol": user(
                    inline={
                        "p": policy(
                            allow(
                                "lambda:UpdateFunctionCode",
                                f"{FUNCTION_PREFIX}:*",
                            )
                        )
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
            functions={
                "other": {"role": "lambda-admin"},
                "reports": {"role": "lambda-admin", "triggers": ["events:rule/nightly"]},
            },
        )
    )
    result = UpdateFunctionCodeRule().evaluate(acct)
    assert [(e.src, e.dst) for e in result.edges] == [("user:carol", "role:lambda-admin")]
    assert result.edges[0].steps[0].resource == REPORTS_ARN


def test_trigger_schema_must_be_list_of_non_empty_strings():
    with pytest.raises(SnapshotError):
        parse_snapshot(
            snapshot(
                roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
                functions={"reports": {"role": "lambda-admin", "triggers": "events:rule"}},
            )
        )
