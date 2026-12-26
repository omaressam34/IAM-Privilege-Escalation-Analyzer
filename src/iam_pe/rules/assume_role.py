"""PE-ASSUME-ROLE: assume a role that trusts the caller.

An edge P -> R exists when P's identity policies allow ``sts:AssumeRole`` on
R's ARN **and** R's trust policy allows P to assume it. Edges are emitted for
every role R, not only privileged ones, so that multi-hop chains
(P -> R1 -> R2) are found by the graph search.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Effect, evaluate, principal_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal

RULE_ID = "PE-ASSUME-ROLE"
RULE_TITLE = "Assume a role that trusts the caller"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict the role's trust policy to the specific principals that need to assume it, "
    "add conditions (e.g. aws:PrincipalArn, aws:PrincipalOrgID, sts:ExternalId) where appropriate, "
    "and remove sts:AssumeRole permissions from identities that do not need them."
)


class AssumeRoleRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        roles = [principal for principal in account.principals.values() if principal.kind == "role"]

        for principal in account.principals.values():
            for role in roles:
                if role.id == principal.id:
                    continue
                steps = self._steps(account, principal, role, context)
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
                    # Nothing is denied, but the identity or trust side is UNKNOWN.
                    result.unconfirmed.append(
                        UnconfirmedEdge(src=principal.id, dst=role.id, rule_id=self.id, steps=steps)
                    )
        return result

    def _steps(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        context: Mapping[str, Any] | None,
    ) -> tuple[Step, ...]:
        return (
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=evaluate(account, principal, "sts:AssumeRole", role.arn, context),
                description=f"{principal.id} is allowed by identity policy to call sts:AssumeRole",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=principal_can_assume(account, role, principal, context),
                description=f"{role.id} trust policy allows {principal.id} to assume it",
            ),
        )
