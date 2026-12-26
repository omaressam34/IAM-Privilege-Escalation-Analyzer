"""PE-CREATE-ACCESS-KEY: create programmatic credentials for a privileged user.

``iam:CreateAccessKey`` creates an access key pair for an IAM user, and the
caller receives the secret key at creation time. A principal that can call it
on another user's ARN can therefore authenticate as that user. When the target
user is admin-equivalent, that is an escalation edge ``P -> user:U``.

An edge P -> U exists when:

1. ``U`` is an IAM user and ``P != U``;
2. ``U`` is admin-equivalent (``is_privileged``);
3. ``P`` may call ``iam:CreateAccessKey`` on ``U``'s ARN.

The second step probes the created key's result: the evaluator's decision for
``U`` on ``*`` on ``*``. Only admin-equivalent target users are reported, and a
definite DENY disqualifies the candidate; no DENY with an UNKNOWN evaluated
step yields an unconfirmed edge. Whether the target user already has the
maximum of two access keys is not modeled in the snapshot.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Effect, evaluate
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal
from ..targets import ADMIN_ACTION, ADMIN_RESOURCE, is_privileged

RULE_ID = "PE-CREATE-ACCESS-KEY"
RULE_TITLE = "Create an access key for an admin-equivalent user"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:CreateAccessKey to administrators and to the identity that owns the "
    "user; remove it from principals that do not manage user credentials, and use "
    "permission boundaries or SCPs to prevent key creation on privileged users."
)


class CreateAccessKeyRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        users = sorted(
            (principal for principal in account.principals.values() if principal.kind == "user"),
            key=lambda user: user.id,
        )
        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            for user in users:
                if user.id == principal.id:
                    continue
                if not is_privileged(account, user, context):
                    continue
                steps = self._steps(account, principal, user, context)
                if any(step.decision.effect is Effect.DENY for step in steps):
                    continue
                if all(step.decision.allowed for step in steps):
                    result.edges.append(
                        Edge(
                            src=principal.id,
                            dst=user.id,
                            rule_id=self.id,
                            severity=self.severity,
                            title=self.title,
                            steps=steps,
                            remediation=self.remediation,
                        )
                    )
                else:
                    result.unconfirmed.append(
                        UnconfirmedEdge(src=principal.id, dst=user.id, rule_id=self.id, steps=steps)
                    )
        return result

    def _steps(
        self,
        account: Account,
        principal: Principal,
        user: Principal,
        context: Mapping[str, Any] | None,
    ) -> tuple[Step, ...]:
        return (
            Step(
                action="iam:CreateAccessKey",
                resource=user.arn,
                decision=evaluate(account, principal, "iam:CreateAccessKey", user.arn, context),
                description=f"Create a new access key for {user.id}",
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=evaluate(account, user, ADMIN_ACTION, ADMIN_RESOURCE, context),
                description=(
                    f"Use the created access key to act as {user.id}, which is admin-equivalent"
                ),
            ),
        )
