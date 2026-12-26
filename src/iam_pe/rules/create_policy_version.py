"""PE-CREATE-POLICY-VERSION: rewrite a managed policy's default version to gain admin.

``iam:CreatePolicyVersion`` creates a new version of a customer managed policy;
with ``SetAsDefault`` that version becomes the operative document for every
principal the policy is attached to (users, groups' members, roles).

For every principal ``P`` the rule looks for a managed policy ``M`` where:

1. ``P``'s identity policies allow ``iam:CreatePolicyVersion`` on ``M``'s ARN
   (a definite DENY disqualifies the candidate; UNKNOWN keeps it unconfirmed),
2. either ``M`` is attached to ``P`` directly or through a group ``P`` belongs
   to (self-escalation), or ``M`` is attached to a role ``R`` (``R != P``) that
   ``P`` may assume (identity allow for ``sts:AssumeRole`` + trust allow),
3. the post-modification state makes the affected principal admin-equivalent:
   ``M``'s document is replaced by ``Allow '*' on '*'`` and the principal's
   effective identity policies (including any permission boundary and explicit
   denies) are probed with the evaluator for ``*`` on ``*``.

Edges point to the virtual terminal node ``admin-equivalent``: the source
principal gains admin-equivalent permissions. The graph search turns these
edges into findings and can prepend chains (e.g. a principal that can assume
the source role).

``iam:SetDefaultPolicyVersion`` is handled separately by
``PE-SET-DEFAULT-POLICY-VERSION`` (``rules/set_default_policy_version.py``):
it can only activate an existing non-default version when the snapshot carries
managed-policy version history (see docs/design.md).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ..evaluator import Effect, evaluate, principal_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..loader import parse_policy
from ..models import Account, ManagedPolicy, PolicyDocument, Principal
from ..targets import ADMIN_ACTION, ADMIN_EQUIVALENT, ADMIN_RESOURCE

RULE_ID = "PE-CREATE-POLICY-VERSION"
RULE_TITLE = "Create a new default version of a managed policy to gain admin"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Do not grant iam:CreatePolicyVersion on customer managed policies that are attached to the "
    "caller, their groups, or roles they can assume. Restrict policy-version permissions "
    "(iam:CreatePolicyVersion, iam:SetDefaultPolicyVersion, iam:DeletePolicyVersion) to "
    "administrators, and use permission boundaries / SCPs to cap effective permissions."
)

_ADMIN_VERSION_DOCUMENT: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "NewAdminVersion",
            "Effect": "Allow",
            "Action": ADMIN_ACTION,
            "Resource": ADMIN_RESOURCE,
        }
    ],
}

Candidate = tuple[bool, tuple[Step, ...]]


def _short_name(policy: ManagedPolicy) -> str:
    return policy.name


def _policy_arn(account: Account, policy: ManagedPolicy) -> str:
    if policy.arn is not None:
        return policy.arn
    return f"arn:aws:iam::{account.account_id}:policy/{policy.name}"


def _account_managed_policies(account: Account) -> dict[str, ManagedPolicy]:
    """Managed policies attached anywhere in the snapshot, sorted by name."""
    attached_direct: set[str] = set()
    attached_group: set[str] = set()
    for principal in account.principals.values():
        attached_direct.update(principal.managed_policies)
        for doc in principal.group_policies.values():
            if doc.name.startswith("managed:"):
                attached_group.add(doc.name[len("managed:"):])
    attached = attached_direct | attached_group
    return {
        name: policy
        for name, policy in sorted(account.managed_policies.items())
        if name in attached
    }


def _attachment(principal: Principal, policy: ManagedPolicy) -> str | None:
    """How ``policy`` is attached to ``principal``: 'direct', 'group' or None."""
    if policy.name in principal.managed_policies:
        return "direct"
    if any(doc.name == policy.document.name for doc in principal.group_policies.values()):
        return "group"
    return None


def _with_admin_version(
    principal: Principal, policy: ManagedPolicy, admin_doc: PolicyDocument
) -> Principal:
    """Copy of ``principal`` with every attachment of ``policy`` replaced by ``admin_doc``."""
    managed = {
        name: (admin_doc if name == policy.name else doc)
        for name, doc in principal.managed_policies.items()
    }
    group = {
        key: (admin_doc if doc.name == policy.document.name else doc)
        for key, doc in principal.group_policies.items()
    }
    return replace(principal, managed_policies=managed, group_policies=group)


class CreatePolicyVersionRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        policies = _account_managed_policies(account)
        roles = sorted(
            (principal for principal in account.principals.values() if principal.kind == "role"),
            key=lambda principal: principal.id,
        )

        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            candidates: list[Candidate] = []
            for policy in policies.values():
                if policy.is_aws_managed:
                    # AWS managed policies do not allow CreatePolicyVersion.
                    continue
                arn = _policy_arn(account, policy)
                admin_doc = parse_policy(
                    _ADMIN_VERSION_DOCUMENT,
                    f"{policy.document.name} (new default version)",
                )

                attachment = _attachment(principal, policy)
                if attachment is not None:
                    candidate = self._self_candidate(
                        account, principal, policy, attachment, arn, admin_doc, context
                    )
                    if candidate is not None:
                        candidates.append(candidate)

                for role in roles:
                    if role.id == principal.id:
                        continue
                    if policy.name not in role.managed_policies:
                        continue
                    candidate = self._role_candidate(
                        account, principal, role, policy, arn, admin_doc, context
                    )
                    if candidate is not None:
                        candidates.append(candidate)

            if not candidates:
                continue
            confirmed = next((steps for ok, steps in candidates if ok), None)
            steps = confirmed if confirmed is not None else candidates[0][1]
            if confirmed is not None:
                result.edges.append(
                    Edge(
                        src=principal.id,
                        dst=ADMIN_EQUIVALENT,
                        rule_id=self.id,
                        severity=self.severity,
                        title=self.title,
                        steps=steps,
                        remediation=self.remediation,
                    )
                )
            else:
                result.unconfirmed.append(
                    UnconfirmedEdge(src=principal.id, dst=ADMIN_EQUIVALENT, rule_id=self.id, steps=steps)
                )
        return result

    def _self_candidate(
        self,
        account: Account,
        principal: Principal,
        policy: ManagedPolicy,
        attachment: str,
        arn: str,
        admin_doc: PolicyDocument,
        context: Mapping[str, Any] | None = None,
    ) -> Candidate | None:
        create = evaluate(account, principal, "iam:CreatePolicyVersion", arn, context)
        if create.effect is Effect.DENY:
            return None
        escalated = _with_admin_version(principal, policy, admin_doc)
        post = evaluate(account, escalated, ADMIN_ACTION, ADMIN_RESOURCE, context)
        if post.effect is Effect.DENY:
            return None
        via = "attached directly" if attachment == "direct" else "attached through a group"
        steps = (
            Step(
                action="iam:CreatePolicyVersion",
                resource=arn,
                decision=create,
                description=(
                    f"Create a new default version of managed policy {_short_name(policy)} "
                    "that allows '*' on '*'"
                ),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=post,
                description=(
                    f"After the new default version becomes operative, {principal.id} is "
                    f"admin-equivalent (policy {via})"
                ),
            ),
        )
        return (all(step.decision.allowed for step in steps), steps)

    def _role_candidate(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        policy: ManagedPolicy,
        arn: str,
        admin_doc: PolicyDocument,
        context: Mapping[str, Any] | None = None,
    ) -> Candidate | None:
        create = evaluate(account, principal, "iam:CreatePolicyVersion", arn, context)
        if create.effect is Effect.DENY:
            return None
        escalated_role = _with_admin_version(role, policy, admin_doc)
        post = evaluate(account, escalated_role, ADMIN_ACTION, ADMIN_RESOURCE, context)
        if post.effect is Effect.DENY:
            return None
        identity_assume = evaluate(account, principal, "sts:AssumeRole", role.arn, context)
        if identity_assume.effect is Effect.DENY:
            return None
        trust = principal_can_assume(account, role, principal, context)
        if trust.effect is Effect.DENY:
            return None
        steps = (
            Step(
                action="iam:CreatePolicyVersion",
                resource=arn,
                decision=create,
                description=(
                    f"Create a new default version of managed policy {_short_name(policy)} "
                    f"(attached to {role.id}) that allows '*' on '*'"
                ),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=post,
                description=f"After the new default version becomes operative, {role.id} is admin-equivalent",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=identity_assume,
                description=f"{principal.id} is allowed by identity policy to call sts:AssumeRole on {role.id}",
            ),
            Step(
                action="sts:AssumeRole",
                resource=role.arn,
                decision=trust,
                description=f"{role.id} trust policy allows {principal.id} to assume it",
            ),
        )
        return (all(step.decision.allowed for step in steps), steps)
