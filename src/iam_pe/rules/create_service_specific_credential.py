"""PE-CREATE-SERVICE-CREDENTIAL: create a service-specific credential for an admin user.

``iam:CreateServiceSpecificCredential`` creates a username/password pair scoped
to one AWS service (for example CodeCommit Git credentials) for an IAM user,
and the caller receives the generated password at creation time. A principal
that can call it on another user's ARN can authenticate as that user for the
credential's service. When the target user is admin-equivalent, that is
reported as an escalation edge ``P -> user:U`` following the same credential
takeover model as ``PE-CREATE-ACCESS-KEY``.

An edge P -> U exists when:

1. ``U`` is an IAM user and ``P != U``;
2. ``U`` is admin-equivalent (``is_privileged``);
3. ``P`` may call ``iam:CreateServiceSpecificCredential`` on ``U``'s ARN.

The second step probes the resulting credentials: the evaluator's decision for
``U`` on ``*`` on ``*``. A definite DENY disqualifies the candidate; no DENY
with an UNKNOWN evaluated step yields an unconfirmed edge.

Scope note: AWS service-specific credentials are scoped to the requested
service, so the credential itself grants the target user's permissions for that
service rather than full IAM administrator access. The snapshot does not model
the requested service name or existing service-specific credentials; the rule
reports takeover of an admin-equivalent target and states this limitation in
the report documentation.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Effect, evaluate
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal
from ..targets import ADMIN_ACTION, ADMIN_RESOURCE, is_privileged

RULE_ID = "PE-CREATE-SERVICE-CREDENTIAL"
RULE_TITLE = "Create a service-specific credential for an admin-equivalent user"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:CreateServiceSpecificCredential to administrators and to the user "
    "that owns the credentials; remove it from principals that do not manage service "
    "credentials, and avoid granting it on admin-equivalent users. Where delegation is "
    "required, scope the action to specific user ARNs and service names."
)


class CreateServiceSpecificCredentialRule:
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
                action="iam:CreateServiceSpecificCredential",
                resource=user.arn,
                decision=evaluate(
                    account, principal, "iam:CreateServiceSpecificCredential", user.arn, context
                ),
                description=(
                    f"Create a service-specific credential for {user.id} and receive its password"
                ),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=evaluate(account, user, ADMIN_ACTION, ADMIN_RESOURCE, context),
                description=(
                    f"Use the service-specific credential to act as {user.id}, "
                    "which is admin-equivalent (credential is scoped to the requested service)"
                ),
            ),
        )
