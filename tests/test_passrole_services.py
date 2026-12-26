import pytest

from factories import (
    ACCOUNT_ID,
    ADMIN_POLICY,
    ADMIN_ROLE_ARN,
    LAMBDA_TRUST,
    account,
    allow,
    deny,
    policy,
    role,
    snapshot,
    user,
)
from iam_pe.analyzer import analyze_account
from iam_pe.rules.passrole_services import (
    PassRoleCloudFormationRule,
    PassRoleDataPipelineRule,
    PassRoleEcsRule,
    PassRoleGlueRule,
    PassRoleSageMakerRule,
)

SERVICE_CASES = [
    (
        PassRoleCloudFormationRule,
        "PE-PASSROLE-CLOUDFORMATION",
        "cloudformation.amazonaws.com",
        ["cloudformation:CreateStack"],
        [f"arn:aws:cloudformation:us-east-1:{ACCOUNT_ID}:stack/*"],
    ),
    (
        PassRoleGlueRule,
        "PE-PASSROLE-GLUE",
        "glue.amazonaws.com",
        ["glue:CreateJob", "glue:StartJobRun"],
        [f"arn:aws:glue:us-east-1:{ACCOUNT_ID}:job/*"] * 2,
    ),
    (
        PassRoleEcsRule,
        "PE-PASSROLE-ECS",
        "ecs-tasks.amazonaws.com",
        ["ecs:RegisterTaskDefinition", "ecs:RunTask"],
        [f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:task-definition/*"] * 2,
    ),
    (
        PassRoleSageMakerRule,
        "PE-PASSROLE-SAGEMAKER",
        "sagemaker.amazonaws.com",
        [
            "sagemaker:CreateNotebookInstance",
            "sagemaker:CreatePresignedNotebookInstanceUrl",
        ],
        [f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:notebook-instance/*"] * 2,
    ),
    (
        PassRoleDataPipelineRule,
        "PE-PASSROLE-DATA-PIPELINE",
        "datapipeline.amazonaws.com",
        [
            "datapipeline:CreatePipeline",
            "datapipeline:PutPipelineDefinition",
            "datapipeline:ActivatePipeline",
        ],
        [f"arn:aws:datapipeline:us-east-1:{ACCOUNT_ID}:pipeline/*"] * 3,
    ),
]


def _trust(service: str) -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": service},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _caller(action_resources: list[tuple[str, str]], **extra) -> dict:
    statements = [allow("iam:PassRole", ADMIN_ROLE_ARN, sid="PassAdminRole")]
    for index, (action, resource) in enumerate(action_resources):
        statements.append(allow(action, resource, sid=f"Step{index}", **extra))
    return policy(*statements)


@pytest.mark.parametrize(
    "rule_cls,rule_id,service,actions,resources", SERVICE_CASES
)
def test_service_passrole_chain_confirms(rule_cls, rule_id, service, actions, resources):
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _caller(list(zip(actions, resources)))}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_trust(service))},
        )
    )
    result = rule_cls().evaluate(acct)
    assert [(e.src, e.dst, e.rule_id) for e in result.edges] == [
        ("user:alice", "role:lambda-admin", rule_id)
    ]
    edge = result.edges[0]
    assert [step.action for step in edge.steps] == ["iam:PassRole", *actions, "sts:AssumeRole"]
    assert [step.resource for step in edge.steps[1:-1]] == resources
    assert [step.decision.effect.value for step in edge.steps] == ["ALLOW"] * len(edge.steps)
    assert result.unconfirmed == []

    report = analyze_account(acct)
    assert [(f["source"], f["target"], f["rule"]) for f in report["findings"]] == [
        ("user:alice", "role:lambda-admin", rule_id)
    ]


@pytest.mark.parametrize(
    "rule_cls,rule_id,service,actions,resources", SERVICE_CASES
)
def test_missing_last_service_action_blocks_chain(rule_cls, rule_id, service, actions, resources):
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _caller(list(zip(actions[:-1], resources[:-1])))}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_trust(service))},
        )
    )
    result = rule_cls().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


@pytest.mark.parametrize(
    "rule_cls,rule_id,service,actions,resources", SERVICE_CASES
)
def test_untrusted_service_role_blocks_chain(rule_cls, rule_id, service, actions, resources):
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={"p": _caller(list(zip(actions, resources)))}
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=LAMBDA_TRUST)},
        )
    )
    result = rule_cls().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


@pytest.mark.parametrize(
    "rule_cls,rule_id,service,actions,resources", SERVICE_CASES
)
def test_missing_passrole_blocks_chain(rule_cls, rule_id, service, actions, resources):
    statements = [
        allow(action, resource, sid=f"Step{index}")
        for index, (action, resource) in enumerate(zip(actions, resources))
    ]
    acct = account(
        snapshot(
            users={"alice": user(inline={"p": policy(*statements)})},
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_trust(service))},
        )
    )
    result = rule_cls().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


@pytest.mark.parametrize(
    "rule_cls,rule_id,service,actions,resources", SERVICE_CASES
)
def test_explicit_deny_on_service_action_blocks_chain(rule_cls, rule_id, service, actions, resources):
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "allow": _caller(list(zip(actions, resources))),
                        "deny": policy(deny(actions[-1], "*", sid="DenyServiceAction")),
                    }
                )
            },
            roles={"lambda-admin": role(inline={"admin": ADMIN_POLICY}, trust=_trust(service))},
        )
    )
    result = rule_cls().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_scoped_service_resource_that_does_not_match_new_resource_blocks():
    # The probe asks about a brand-new task definition; a permission scoped to a
    # concrete existing definition does not match it.
    other_task_definition = (
        f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:task-definition/existing:1"
    )
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("ecs:RegisterTaskDefinition", other_task_definition),
                            allow("ecs:RunTask", other_task_definition),
                        )
                    }
                )
            },
            roles={
                "lambda-admin": role(
                    inline={"admin": ADMIN_POLICY}, trust=_trust("ecs-tasks.amazonaws.com")
                )
            },
        )
    )
    result = PassRoleEcsRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []


def test_conditional_service_action_is_unconfirmed_until_context_supplied():
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-example123"}}
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow(
                                "glue:CreateJob",
                                f"arn:aws:glue:us-east-1:{ACCOUNT_ID}:job/*",
                                Condition=condition,
                            ),
                            allow(
                                "glue:StartJobRun",
                                f"arn:aws:glue:us-east-1:{ACCOUNT_ID}:job/*",
                            ),
                        )
                    }
                )
            },
            roles={
                "lambda-admin": role(
                    inline={"admin": ADMIN_POLICY}, trust=_trust("glue.amazonaws.com")
                )
            },
        )
    )
    without = PassRoleGlueRule().evaluate(acct)
    assert without.edges == []
    assert [(e.src, e.dst, e.rule_id) for e in without.unconfirmed] == [
        ("user:alice", "role:lambda-admin", "PE-PASSROLE-GLUE")
    ]
    assert [step.decision.effect.value for step in without.unconfirmed[0].steps] == [
        "ALLOW",
        "UNKNOWN",
        "ALLOW",
        "ALLOW",
    ]

    context = {"aws:PrincipalOrgID": "o-example123"}
    confirmed = PassRoleGlueRule().evaluate(acct, context)
    assert [(e.src, e.dst) for e in confirmed.edges] == [
        ("user:alice", "role:lambda-admin")
    ]
    assert confirmed.unconfirmed == []


def test_non_privileged_target_role_is_ignored():
    acct = account(
        snapshot(
            users={
                "alice": user(
                    inline={
                        "p": policy(
                            allow("iam:PassRole", ADMIN_ROLE_ARN),
                            allow("cloudformation:CreateStack", "*"),
                        )
                    }
                )
            },
            roles={
                "lambda-admin": role(
                    inline={"read": policy(allow("s3:GetObject", "*"))},
                    trust=_trust("cloudformation.amazonaws.com"),
                )
            },
        )
    )
    result = PassRoleCloudFormationRule().evaluate(acct)
    assert result.edges == []
    assert result.unconfirmed == []
