"""PE-UPDATE-TRUST-POLICY: rewrite a role's trust policy to allow yourself in.

``iam:UpdateAssumeRolePolicy`` replaces the trust policy of an IAM role; the
resource checked by IAM is the role ARN. A principal that may call it can
write a trust policy that allows itself to assume the role, but it still needs
an identity-based allow for ``sts:AssumeRole`` on the role to actually assume
it. Together those two permissions give the caller everything needed to become
the role.

An edge P -> R exists when:

1. P != R and the role's **current** trust policy does not already definitely
   allow P (if it does, ``PE-ASSUME-ROLE`` already covers the assumption);
2. P may call ``iam:UpdateAssumeRolePolicy`` on R's ARN; and
3. P may call ``sts:AssumeRole`` on R's ARN.

The trust-policy side of the assumption is supplied by the attack itself: the
caller rewrites the document to allow itself, represented as a synthetic
ALLOW step ("the rewritten trust policy is controlled by the caller"). Edges
are emitted for every role R, privileged or not, so that ``PE-UPDATE-TRUST-POLICY``
composes with other rules in the graph (e.g. P -> R -> admin-equivalent when a
non-privileged R can escalate itself). A definite DENY in any evaluated step
disqualifies the candidate; no DENY with an UNKNOWN evaluated step yields an
unconfirmed edge.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Decision, Effect, evaluate, principal_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal

RULE_ID = "PE-UPDATE-TRUST-POLICY"
RULE_TITLE = "Rewrite a role's trust policy to allow yourself to assume it"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:UpdateAssumeRolePolicy to administrators; remove it from identities "
    "that do not manage role trust policies, and use permission boundaries or SCPs to "
    "prevent trust-policy rewrites on privileged roles."
)


class UpdateTrustPolicyRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        roles = sorted(
            (principal for principal in account.principals.values() if principal.kind == "role"),
            key=lambda role: role.id,
        )
        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            for role in roles:
                if role.id == principal.id:
                    continue
                if principal_can_assume(account, role, principal, context).effect is Effect.ALLOW:
                    # The current trust policy already allows the caller; PE-ASSUME-ROLE covers it.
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
                    result.unconfirmed.append(
                        UnconfirmedEdge(src=principal.id, dst=role.id, rule_id=self.id, steps=steps)
                    )
        return result

    def _steps(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        context: Mapping[str, Any] | None = None,
    ) -> tuple[Step, ...]:
        return (
            Step(
                action="iam:UpdateAssumeRolePolicy",
                resource=role.arn,
                decision=evaluate(account, principal, "iam:UpdateAssumeRolePolicy", role.arn, context),
                description=f"Rewrite the trust policy of {role.id} to allow {principal.id} to assume it",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=evaluate(account, principal, "sts:AssumeRole", role.arn, context),
                description=f"{principal.id} is allowed by identity policy to call sts:AssumeRole on {role.id}",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=Decision(
                    Effect.ALLOW,
                    "the rewritten trust policy is controlled by the caller and allows this assumption",
                ),
                description=f"The rewritten trust policy of {role.id} allows {principal.id} to assume it",
            ),
        )
