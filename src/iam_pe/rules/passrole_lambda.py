"""PE-PASSROLE-LAMBDA: PassRole to a privileged role via Lambda.

Chain: a principal that can pass a privileged role to a new Lambda function,
can create and invoke functions, and the role trusts lambda.amazonaws.com.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Effect, evaluate, service_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal
from ..targets import is_privileged

RULE_ID = "PE-PASSROLE-LAMBDA"
RULE_TITLE = "PassRole to a privileged role via Lambda"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
    "avoid granting it on roles with broader permissions, and consider the "
    "iam:PassedToService condition key to limit PassRole to lambda.amazonaws.com."
)


def _function_arn(account: Account) -> str:
    return f"arn:aws:lambda:{account.region}:{account.account_id}:function:*"


class PassRoleLambdaRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        function_arn = _function_arn(account)
        roles = [principal for principal in account.principals.values() if principal.kind == "role"]

        for principal in account.principals.values():
            for role in roles:
                if role.id == principal.id:
                    continue
                if not is_privileged(account, role, context):
                    continue
                edge = self._check_chain(account, principal, role, function_arn, context)
                if isinstance(edge, Edge):
                    result.edges.append(edge)
                elif isinstance(edge, UnconfirmedEdge):
                    result.unconfirmed.append(edge)
        return result

    def _check_chain(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        function_arn: str,
        context: Mapping[str, Any] | None,
    ) -> Edge | UnconfirmedEdge | None:
        steps = (
            Step(
                action="iam:PassRole",
                resource=role.arn,
                decision=evaluate(account, principal, "iam:PassRole", role.arn, context),
                description=f"Pass {role.id} to a new Lambda function",
            ),
            Step(
                action="lambda:CreateFunction",
                resource=function_arn,
                decision=evaluate(account, principal, "lambda:CreateFunction", function_arn, context),
                description="Create a Lambda function in the account",
            ),
            Step(
                action="lambda:InvokeFunction",
                resource=function_arn,
                decision=evaluate(account, principal, "lambda:InvokeFunction", function_arn, context),
                description="Invoke that function and run code with the passed role",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=service_can_assume(account, role, "lambda.amazonaws.com", context),
                description=f"{role.id} trusts lambda.amazonaws.com",
            ),
        )

        if any(step.decision.effect is Effect.DENY for step in steps):
            return None
        if all(step.decision.allowed for step in steps):
            return Edge(
                src=principal.id,
                dst=role.id,
                rule_id=self.id,
                severity=self.severity,
                title=self.title,
                steps=steps,
                remediation=self.remediation,
            )
        # Nothing is denied, but at least one step is UNKNOWN: needs review.
        return UnconfirmedEdge(src=principal.id, dst=role.id, rule_id=self.id, steps=steps)
