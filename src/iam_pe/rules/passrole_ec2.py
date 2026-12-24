"""PE-PASSROLE-EC2: PassRole to a privileged role via EC2.

Chain: a principal that can pass a privileged role to an EC2 instance, can
launch instances, and the role trusts ec2.amazonaws.com. The caller launches
an instance with an instance profile backed by the role and runs code on it
(via user data) to obtain the role's credentials.

Like ``PE-PASSROLE-LAMBDA``, only admin-equivalent target roles are reported
and a definite DENY in any step disqualifies the candidate; no DENY with an
UNKNOWN step yields an unconfirmed edge. The launch step probes
``ec2:RunInstances`` on the account/region wildcard instance ARN
(``arn:aws:ec2:<region>:<account>:instance/*``); other RunInstances resource
types are not modeled.
"""

from __future__ import annotations

from ..evaluator import Effect, evaluate, service_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal
from ..targets import is_privileged

RULE_ID = "PE-PASSROLE-EC2"
RULE_TITLE = "PassRole to a privileged role via EC2"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
    "avoid granting it on roles with broader permissions, consider the "
    "iam:PassedToService condition key to limit PassRole to ec2.amazonaws.com, and "
    "restrict ec2:RunInstances."
)


def _instance_arn(account: Account) -> str:
    return f"arn:aws:ec2:{account.region}:{account.account_id}:instance/*"


class PassRoleEc2Rule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(self, account: Account) -> RuleResult:
        result = RuleResult()
        instance_arn = _instance_arn(account)
        roles = [principal for principal in account.principals.values() if principal.kind == "role"]

        for principal in account.principals.values():
            for role in roles:
                if role.id == principal.id:
                    continue
                if not is_privileged(account, role):
                    continue
                edge = self._check_chain(account, principal, role, instance_arn)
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
        instance_arn: str,
    ) -> Edge | UnconfirmedEdge | None:
        steps = (
            Step(
                action="iam:PassRole",
                resource=role.arn,
                decision=evaluate(account, principal, "iam:PassRole", role.arn),
                description=f"Pass {role.id} to a new EC2 instance",
            ),
            Step(
                action="ec2:RunInstances",
                resource=instance_arn,
                decision=evaluate(account, principal, "ec2:RunInstances", instance_arn),
                description="Launch an EC2 instance with an instance profile backed by the passed role",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=service_can_assume(account, role, "ec2.amazonaws.com"),
                description=f"{role.id} trusts ec2.amazonaws.com",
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
