"""PassRole-to-service chains for CloudFormation, Glue, ECS, SageMaker and Data Pipeline.

Each rule models a service that runs attacker-supplied work with an execution
role passed to it. A chain ``P -> R`` exists when:

1. ``R`` is a role, ``R != P``, and ``R`` is admin-equivalent;
2. ``P`` may call ``iam:PassRole`` on ``R``'s ARN;
3. ``P`` may call every service-specific action listed for the rule on the
   service's account/region wildcard resource;
4. ``R``'s trust policy lets the service principal assume the role.

Service chains and required actions:

- **CloudFormation** (``cloudformation.amazonaws.com``): ``cloudformation:CreateStack``
  on ``arn:aws:cloudformation:<region>:<account>:stack/*``. The stack runs its
  template operations with the passed role.
- **Glue** (``glue.amazonaws.com``): ``glue:CreateJob`` and ``glue:StartJobRun``
  on ``arn:aws:glue:<region>:<account>:job/*``. The job script executes with the
  passed role.
- **ECS** (``ecs-tasks.amazonaws.com``): ``ecs:RegisterTaskDefinition`` and
  ``ecs:RunTask`` on ``arn:aws:ecs:<region>:<account>:task-definition/*``.
  Registering a task definition with the privileged task role is required
  because existing task definitions are not modeled.
- **SageMaker** (``sagemaker.amazonaws.com``): ``sagemaker:CreateNotebookInstance``
  and ``sagemaker:CreatePresignedNotebookInstanceUrl`` on
  ``arn:aws:sagemaker:<region>:<account>:notebook-instance/*``. The notebook
  instance runs with the passed role and the presigned URL lets the attacker
  execute code in it.
- **Data Pipeline** (``datapipeline.amazonaws.com``): ``datapipeline:CreatePipeline``,
  ``datapipeline:PutPipelineDefinition`` and ``datapipeline:ActivatePipeline`` on
  ``arn:aws:datapipeline:<region>:<account>:pipeline/*``. Running pipeline
  activities uses the passed role.

All steps are evaluated with the caller's identity policies, permission
boundary and explicit denies (and the current condition context). A definite
DENY in any step disqualifies the candidate; no DENY with at least one UNKNOWN
step yields an unconfirmed edge. Only admin-equivalent target roles are
reported, matching ``PE-PASSROLE-LAMBDA`` / ``PE-PASSROLE-EC2``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from ..evaluator import Effect, evaluate, service_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal
from ..targets import is_privileged


@dataclass(frozen=True)
class _ServiceAction:
    action: str
    resource: str
    description: str


class _ServicePassRoleRule:
    id = ""
    title = ""
    severity = "high"
    remediation = ""
    service_principal = ""

    def _service_actions(self, account: Account) -> tuple[_ServiceAction, ...]:
        raise NotImplementedError

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        roles = sorted(
            (principal for principal in account.principals.values() if principal.kind == "role"),
            key=lambda role: role.id,
        )
        service_actions = self._service_actions(account)

        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            for role in roles:
                if role.id == principal.id:
                    continue
                if not is_privileged(account, role, context):
                    continue
                steps = self._steps(account, principal, role, service_actions, context)
                if any(step.decision.effect is Effect.DENY for step in steps):
                    continue
                if all(step.decision.allowed for step in steps):
                    result.edges.append(
                        Edge(
                            src=principal.id,
                            dst=role.id,
                            rule_id=self.id,
                            severity=self.severity,
                            title=self.title,
                            steps=steps,
                            remediation=self.remediation,
                        )
                    )
                else:
                    result.unconfirmed.append(
                        UnconfirmedEdge(src=principal.id, dst=role.id, rule_id=self.id, steps=steps)
                    )
        return result

    def _steps(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        service_actions: tuple[_ServiceAction, ...],
        context: Mapping[str, Any] | None,
    ) -> tuple[Step, ...]:
        steps = [
            Step(
                action="iam:PassRole",
                resource=role.arn,
                decision=evaluate(account, principal, "iam:PassRole", role.arn, context),
                description=(
                    f"Pass {role.id} to {self.service_principal} as the execution role"
                ),
            )
        ]
        for service_action in service_actions:
            steps.append(
                Step(
                    action=service_action.action,
                    resource=service_action.resource,
                    decision=evaluate(
                        account, principal, service_action.action, service_action.resource, context
                    ),
                    description=service_action.description,
                )
            )
        steps.append(
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=service_can_assume(account, role, self.service_principal, context),
                description=f"{role.id} trusts {self.service_principal}",
            )
        )
        return tuple(steps)


class PassRoleCloudFormationRule(_ServicePassRoleRule):
    id = "PE-PASSROLE-CLOUDFORMATION"
    title = "PassRole to a privileged role via CloudFormation"
    service_principal = "cloudformation.amazonaws.com"
    remediation = (
        "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
        "avoid granting it on roles with broader permissions, use the "
        "iam:PassedToService condition key to limit PassRole to "
        "cloudformation.amazonaws.com, and restrict cloudformation:CreateStack "
        "(and UpdateStack/ChangeSet execution actions) to trusted deployers."
    )

    def _service_actions(self, account: Account) -> tuple[_ServiceAction, ...]:
        stack_arn = f"arn:aws:cloudformation:{account.region}:{account.account_id}:stack/*"
        return (
            _ServiceAction(
                "cloudformation:CreateStack",
                stack_arn,
                "Create a CloudFormation stack that runs its resources with the passed role",
            ),
        )


class PassRoleGlueRule(_ServicePassRoleRule):
    id = "PE-PASSROLE-GLUE"
    title = "PassRole to a privileged role via AWS Glue"
    service_principal = "glue.amazonaws.com"
    remediation = (
        "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
        "avoid granting it on roles with broader permissions, use the "
        "iam:PassedToService condition key to limit PassRole to glue.amazonaws.com, "
        "and restrict glue:CreateJob / glue:StartJobRun to trusted data engineers."
    )

    def _service_actions(self, account: Account) -> tuple[_ServiceAction, ...]:
        job_arn = f"arn:aws:glue:{account.region}:{account.account_id}:job/*"
        return (
            _ServiceAction(
                "glue:CreateJob",
                job_arn,
                "Create a Glue job configured to run with the passed role",
            ),
            _ServiceAction(
                "glue:StartJobRun",
                job_arn,
                "Start the Glue job so its script executes with the passed role",
            ),
        )


class PassRoleEcsRule(_ServicePassRoleRule):
    id = "PE-PASSROLE-ECS"
    title = "PassRole to a privileged role via Amazon ECS"
    service_principal = "ecs-tasks.amazonaws.com"
    remediation = (
        "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
        "avoid granting it on roles with broader permissions, use the "
        "iam:PassedToService condition key to limit PassRole to "
        "ecs-tasks.amazonaws.com, and restrict ecs:RegisterTaskDefinition / "
        "ecs:RunTask to trusted deployers."
    )

    def _service_actions(self, account: Account) -> tuple[_ServiceAction, ...]:
        task_definition_arn = (
            f"arn:aws:ecs:{account.region}:{account.account_id}:task-definition/*"
        )
        return (
            _ServiceAction(
                "ecs:RegisterTaskDefinition",
                task_definition_arn,
                "Register an ECS task definition whose task role is the passed role",
            ),
            _ServiceAction(
                "ecs:RunTask",
                task_definition_arn,
                "Run the task definition so containers execute with the passed task role",
            ),
        )


class PassRoleSageMakerRule(_ServicePassRoleRule):
    id = "PE-PASSROLE-SAGEMAKER"
    title = "PassRole to a privileged role via Amazon SageMaker"
    service_principal = "sagemaker.amazonaws.com"
    remediation = (
        "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
        "avoid granting it on roles with broader permissions, use the "
        "iam:PassedToService condition key to limit PassRole to "
        "sagemaker.amazonaws.com, and restrict sagemaker:CreateNotebookInstance / "
        "sagemaker:CreatePresignedNotebookInstanceUrl to trusted ML operators."
    )

    def _service_actions(self, account: Account) -> tuple[_ServiceAction, ...]:
        notebook_arn = (
            f"arn:aws:sagemaker:{account.region}:{account.account_id}:notebook-instance/*"
        )
        return (
            _ServiceAction(
                "sagemaker:CreateNotebookInstance",
                notebook_arn,
                "Create a SageMaker notebook instance running with the passed role",
            ),
            _ServiceAction(
                "sagemaker:CreatePresignedNotebookInstanceUrl",
                notebook_arn,
                "Request a presigned URL to open the notebook and run code with the passed role",
            ),
        )


class PassRoleDataPipelineRule(_ServicePassRoleRule):
    id = "PE-PASSROLE-DATA-PIPELINE"
    title = "PassRole to a privileged role via AWS Data Pipeline"
    service_principal = "datapipeline.amazonaws.com"
    remediation = (
        "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
        "avoid granting it on roles with broader permissions, use the "
        "iam:PassedToService condition key to limit PassRole to "
        "datapipeline.amazonaws.com, and restrict datapipeline:CreatePipeline, "
        "datapipeline:PutPipelineDefinition and datapipeline:ActivatePipeline "
        "(or datapipeline:*) to trusted operators."
    )

    def _service_actions(self, account: Account) -> tuple[_ServiceAction, ...]:
        pipeline_arn = (
            f"arn:aws:datapipeline:{account.region}:{account.account_id}:pipeline/*"
        )
        return (
            _ServiceAction(
                "datapipeline:CreatePipeline",
                pipeline_arn,
                "Create a Data Pipeline definition",
            ),
            _ServiceAction(
                "datapipeline:PutPipelineDefinition",
                pipeline_arn,
                "Define pipeline activities that execute with the passed role",
            ),
            _ServiceAction(
                "datapipeline:ActivatePipeline",
                pipeline_arn,
                "Activate the pipeline so its activities run with the passed role",
            ),
        )
