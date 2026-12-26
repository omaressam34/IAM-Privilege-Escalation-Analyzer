"""PE-UPDATE-FUNCTION-CODE: update a Lambda function's code to run as a privileged role.

``lambda:UpdateFunctionCode`` replaces the code of an existing Lambda function.
The function executes with its execution role, so a caller that can replace the
code and trigger an execution can run arbitrary code with the execution role's
permissions. Execution is possible when either:

- the caller may call ``lambda:InvokeFunction`` on the function ARN, or
- the function has an existing event trigger (``triggers`` in the snapshot's
  ``functions`` entry, for example an EventBridge rule or an S3 notification),
  which invokes the replaced code without any caller permission. In that case
  the invocation step is a synthetic ALLOW describing the trigger.

The snapshot's optional ``functions`` map binds each function name to a role;
the rule resolves the concrete function ARN
(``arn:aws:lambda:<region>:<account>:function:<name>``) and the role principal.
Only functions backed by admin-equivalent roles are reported (same scope as
``PE-PASSROLE-LAMBDA`` / ``PE-PASSROLE-EC2``), and the execution role must
trust ``lambda.amazonaws.com``. A definite DENY in any step disqualifies the
candidate; no DENY with an UNKNOWN step yields an unconfirmed edge. For one
(principal, role) pair the first confirmed function in sorted name order is the
witness, otherwise the first unconfirmed one.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Decision, Effect, evaluate, service_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, LambdaFunction, Principal
from ..targets import is_privileged

RULE_ID = "PE-UPDATE-FUNCTION-CODE"
RULE_TITLE = "Update a Lambda function's code to run with a privileged role"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict lambda:UpdateFunctionCode and lambda:InvokeFunction to the principals "
    "that maintain each function; keep deployment permissions separate from execution "
    "roles, and avoid attaching admin-equivalent roles to functions whose code can be "
    "changed by less-privileged principals."
)

Candidate = tuple[bool, tuple[Step, ...]]


class UpdateFunctionCodeRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        functions_by_role: dict[str, list[LambdaFunction]] = {}
        for function in sorted(account.functions.values(), key=lambda item: item.name):
            functions_by_role.setdefault(function.role_id, []).append(function)

        roles = sorted(
            (principal for principal in account.principals.values() if principal.kind == "role"),
            key=lambda role: role.id,
        )
        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            for role in roles:
                if role.id == principal.id:
                    continue
                functions = functions_by_role.get(role.id)
                if not functions or not is_privileged(account, role, context):
                    continue
                trust = service_can_assume(account, role, "lambda.amazonaws.com", context)
                candidates: list[Candidate] = []
                for function in functions:
                    steps = self._steps(account, principal, role, function, trust, context)
                    if any(step.decision.effect is Effect.DENY for step in steps):
                        continue
                    candidates.append((all(step.decision.allowed for step in steps), steps))
                if not candidates:
                    continue
                confirmed = next((steps for ok, steps in candidates if ok), None)
                steps = confirmed if confirmed is not None else candidates[0][1]
                if confirmed is not None:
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
        function: LambdaFunction,
        trust: Decision,
        context: Mapping[str, Any] | None,
    ) -> tuple[Step, ...]:
        if function.triggers:
            trigger_text = ", ".join(function.triggers)
            invoke_step = Step(
                action="lambda:InvokeFunction",
                resource=function.arn,
                decision=Decision(
                    Effect.ALLOW,
                    f"existing trigger(s) invoke the function: {trigger_text}",
                ),
                description=(
                    f"Lambda function {function.name} already has trigger(s) ({trigger_text}); "
                    f"the replaced code runs with {role.id}'s credentials on the next invocation"
                ),
            )
        else:
            invoke_step = Step(
                action="lambda:InvokeFunction",
                resource=function.arn,
                decision=evaluate(account, principal, "lambda:InvokeFunction", function.arn, context),
                description=(
                    f"Invoke Lambda function {function.name} to run the uploaded code "
                    f"with {role.id}'s credentials"
                ),
            )
        return (
            Step(
                action="lambda:UpdateFunctionCode",
                resource=function.arn,
                decision=evaluate(account, principal, "lambda:UpdateFunctionCode", function.arn, context),
                description=f"Replace the code of Lambda function {function.name}",
            ),
            invoke_step,
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=trust,
                description=f"{role.id} trusts lambda.amazonaws.com",
            ),
        )
