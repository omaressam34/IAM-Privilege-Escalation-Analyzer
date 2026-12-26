"""PE-PASSROLE-EC2: PassRole to a privileged role via EC2.

Chain: a principal that can pass a privileged role to an EC2 instance, can
launch instances, and the role trusts ec2.amazonaws.com. The caller launches
an instance with an instance profile backed by the role and runs code on it
(via user data) to obtain the role's credentials.

Instance profiles are optional in the snapshot (``instance_profiles`` maps a
profile name to a role name or ``{"role": "..."}``):

- When the role already has an instance profile, only PassRole, RunInstances and
  the EC2 trust relationship are needed.
- When the snapshot explicitly contains ``instance_profiles`` (including an
  empty object, as produced by the AWS export importer) and the role has no
  profile, the caller must also be allowed ``iam:CreateInstanceProfile`` and
  ``iam:AddRoleToInstanceProfile``. Those two steps are added to the chain.
- Hand-written snapshots that omit the key keep the legacy assumption that a
  profile can be made available (documented limitation).

Like ``PE-PASSROLE-LAMBDA``, only admin-equivalent target roles are reported
and a definite DENY in any step disqualifies the candidate; no DENY with an
UNKNOWN step yields an unconfirmed edge. The launch step probes
``ec2:RunInstances`` on the account/region wildcard instance ARN
(``arn:aws:ec2:<region>:<account>:instance/*``); other RunInstances resource
types are not modeled.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..evaluator import Effect, evaluate, service_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, InstanceProfile, Principal
from ..targets import is_privileged

RULE_ID = "PE-PASSROLE-EC2"
RULE_TITLE = "PassRole to a privileged role via EC2"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:PassRole to the specific role ARNs the principal actually needs, "
    "avoid granting it on roles with broader permissions, consider the "
    "iam:PassedToService condition key to limit PassRole to ec2.amazonaws.com, and "
    "restrict ec2:RunInstances, iam:CreateInstanceProfile and "
    "iam:AddRoleToInstanceProfile."
)


def _instance_arn(account: Account) -> str:
    return f"arn:aws:ec2:{account.region}:{account.account_id}:instance/*"


def _profile_arn(account: Account) -> str:
    return f"arn:aws:iam::{account.account_id}:instance-profile/*"


class PassRoleEc2Rule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        instance_arn = _instance_arn(account)
        roles = [principal for principal in account.principals.values() if principal.kind == "role"]

        for principal in account.principals.values():
            for role in roles:
                if role.id == principal.id:
                    continue
                if not is_privileged(account, role, context):
                    continue
                edge = self._check_chain(account, principal, role, instance_arn, context)
                if isinstance(edge, Edge):
                    result.edges.append(edge)
                elif isinstance(edge, UnconfirmedEdge):
                    result.unconfirmed.append(edge)
        return result

    def _profile_for(self, account: Account, role: Principal) -> InstanceProfile | None:
        for profile in sorted(account.instance_profiles.values(), key=lambda item: item.name):
            if profile.role_id == role.id:
                return profile
        return None

    def _check_chain(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        instance_arn: str,
        context: Mapping[str, Any] | None,
    ) -> Edge | UnconfirmedEdge | None:
        profile = self._profile_for(account, role)
        steps: list[Step] = []

        if profile is not None:
            pass_description = (
                f"Pass {role.id} to EC2 using existing instance profile {profile.name}"
            )
        elif account.instance_profiles_present:
            profile_arn = _profile_arn(account)
            steps.extend(
                [
                    Step(
                        action="iam:CreateInstanceProfile",
                        resource=profile_arn,
                        decision=evaluate(
                            account, principal, "iam:CreateInstanceProfile", profile_arn, context
                        ),
                        description="Create an EC2 instance profile for the passed role",
                    ),
                    Step(
                        action="iam:AddRoleToInstanceProfile",
                        resource=profile_arn,
                        decision=evaluate(
                            account, principal, "iam:AddRoleToInstanceProfile", profile_arn, context
                        ),
                        description=f"Add {role.id} to the new instance profile",
                    ),
                ]
            )
            pass_description = (
                f"Pass {role.id} to a new EC2 instance through the created instance profile"
            )
        else:
            pass_description = f"Pass {role.id} to a new EC2 instance"

        steps.extend(
            [
                Step(
                    action="iam:PassRole",
                    resource=role.arn,
                    decision=evaluate(account, principal, "iam:PassRole", role.arn, context),
                    description=pass_description,
                ),
                Step(
                    action="ec2:RunInstances",
                    resource=instance_arn,
                    decision=evaluate(account, principal, "ec2:RunInstances", instance_arn, context),
                    description="Launch an EC2 instance with an instance profile backed by the passed role",
                ),
                Step(
                    action="sts:AssumeRole",
                    resource=role.arn,
                    decision=service_can_assume(account, role, "ec2.amazonaws.com", context),
                    description=f"{role.id} trusts ec2.amazonaws.com",
                ),
            ]
        )
        step_tuple = tuple(steps)

        if any(step.decision.effect is Effect.DENY for step in step_tuple):
            return None
        if all(step.decision.allowed for step in step_tuple):
            return Edge(
                src=principal.id,
                dst=role.id,
                rule_id=self.id,
                severity=self.severity,
                title=self.title,
                steps=step_tuple,
                remediation=self.remediation,
            )
        # Nothing is denied, but at least one step is UNKNOWN: needs review.
        return UnconfirmedEdge(src=principal.id, dst=role.id, rule_id=self.id, steps=step_tuple)
