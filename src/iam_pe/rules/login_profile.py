"""PE-CREATE-LOGIN-PROFILE and PE-UPDATE-LOGIN-PROFILE rules.

``iam:CreateLoginProfile`` sets a console password for an IAM user that has no
login profile; ``iam:UpdateLoginProfile`` changes the password of an existing
login profile. A principal that can call either action on another user's ARN
can sign in to the AWS console as that user. When the target user is
admin-equivalent, that is an escalation edge ``P -> user:U``.

An edge P -> U exists when:

1. ``U`` is an IAM user and ``P != U``;
2. ``U`` is admin-equivalent (``is_privileged``);
3. ``P`` may call the corresponding action on ``U``'s ARN;
4. the login-profile precondition holds: ``U`` has no login profile for
   ``CreateLoginProfile`` (the API returns ``EntityAlreadyExists`` otherwise),
   or has one for ``UpdateLoginProfile`` (the API returns ``NoSuchEntity``
   otherwise).

The second step probes the resulting credentials: the evaluator's decision for
``U`` on ``*`` on ``*``. Only admin-equivalent target users are reported, and a
definite DENY disqualifies the candidate; no DENY with an UNKNOWN evaluated
step yields an unconfirmed edge. MFA devices, password policy and whether the
target's credentials are otherwise usable are not modeled in the snapshot.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Effect, evaluate
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, Principal
from ..targets import ADMIN_ACTION, ADMIN_RESOURCE, is_privileged


class _LoginProfileRule:
    id = ""
    title = ""
    severity = "high"
    remediation = ""
    action = ""
    requires_existing_profile = False
    _create_step_description = ""
    _use_description = ""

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
                if user.login_profile is not self.requires_existing_profile:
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
                action=self.action,
                resource=user.arn,
                decision=evaluate(account, principal, self.action, user.arn, context),
                description=self._create_step_description.format(user=user.id),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=evaluate(account, user, ADMIN_ACTION, ADMIN_RESOURCE, context),
                description=self._use_description.format(user=user.id),
            ),
        )


class CreateLoginProfileRule(_LoginProfileRule):
    id = "PE-CREATE-LOGIN-PROFILE"
    title = "Create a console login profile for an admin-equivalent user"
    remediation = (
        "Restrict iam:CreateLoginProfile to administrators and to the identity that owns the "
        "user; remove it from principals that do not manage console credentials, and use "
        "permission boundaries or SCPs to prevent login-profile creation on privileged users."
    )
    action = "iam:CreateLoginProfile"
    requires_existing_profile = False
    _create_step_description = "Create a console login profile (password) for {user}"
    _use_description = "Use the created console password to sign in as {user}, which is admin-equivalent"


class UpdateLoginProfileRule(_LoginProfileRule):
    id = "PE-UPDATE-LOGIN-PROFILE"
    title = "Reset the console password of an admin-equivalent user"
    remediation = (
        "Restrict iam:UpdateLoginProfile to administrators and to the identity that owns the "
        "user; remove it from principals that do not manage console credentials, and use "
        "permission boundaries or SCPs to prevent password resets on privileged users."
    )
    action = "iam:UpdateLoginProfile"
    requires_existing_profile = True
    _create_step_description = "Reset the console login password for {user}"
    _use_description = "Use the reset console password to sign in as {user}, which is admin-equivalent"
