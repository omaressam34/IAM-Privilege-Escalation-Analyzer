"""PE-SET-DEFAULT-POLICY-VERSION: activate an existing non-default admin version.

``iam:SetDefaultPolicyVersion`` switches which existing version of a customer
managed policy is operative for every principal the policy is attached to. It
neither creates a new document nor edits one, so escalation is possible only
when the snapshot's policy history already contains a non-default version that
makes an affected principal admin-equivalent.

For every principal ``P`` the rule looks for a managed policy ``M`` and a
non-default version ``V`` where:

1. ``P``'s identity policies allow ``iam:SetDefaultPolicyVersion`` on ``M``'s
   ARN (a definite DENY disqualifies the candidate; UNKNOWN keeps it
   unconfirmed),
2. either ``M`` is attached to ``P`` directly or through a group ``P`` belongs
   to (self-escalation), or ``M`` is attached to a role ``R`` (``R != P``) that
   ``P`` may assume (identity allow for ``sts:AssumeRole`` + trust allow),
3. after defaulting to ``V``, the affected principal is admin-equivalent:
   every attachment of ``M`` is replaced by ``V`` and the evaluator probes the
   principal's effective identity policies (including any permission boundary
   and explicit denies) for ``*`` on ``*``.

Edges point to the virtual terminal node ``admin-equivalent``. Like
``PE-CREATE-POLICY-VERSION``, one witness per source principal is reported;
confirmed candidates are preferred over unconfirmed ones.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ..evaluator import Effect, evaluate, principal_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, ManagedPolicy, PolicyDocument, Principal
from ..targets import ADMIN_ACTION, ADMIN_EQUIVALENT, ADMIN_RESOURCE

RULE_ID = "PE-SET-DEFAULT-POLICY-VERSION"
RULE_TITLE = "Switch a managed policy's default version to activate an existing admin version"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Do not grant iam:SetDefaultPolicyVersion on customer managed policies that are attached to the "
    "caller, their groups, or roles they can assume. Review non-default policy versions, delete unused "
    "versions, and restrict policy-version permissions (iam:CreatePolicyVersion, "
    "iam:SetDefaultPolicyVersion, iam:DeletePolicyVersion) to administrators."
)

Candidate = tuple[bool, tuple[Step, ...]]


def _policy_arn(account: Account, policy: ManagedPolicy) -> str:
    if policy.arn is not None:
        return policy.arn
    return f"arn:aws:iam::{account.account_id}:policy/{policy.name}"


def _attachment(principal: Principal, policy: ManagedPolicy) -> str | None:
    """How ``policy`` is attached to ``principal``: 'direct', 'group' or None."""
    if policy.name in principal.managed_policies:
        return "direct"
    if any(doc.name == policy.document.name for doc in principal.group_policies.values()):
        return "group"
    return None


def _with_version(principal: Principal, policy: ManagedPolicy, version_doc: PolicyDocument) -> Principal:
    """Copy of ``principal`` with every attachment of ``policy`` replaced by ``version_doc``."""
    replacement = replace(version_doc, name=policy.document.name)
    managed = {
        name: (replacement if name == policy.name else doc)
        for name, doc in principal.managed_policies.items()
    }
    group = {
        key: (replacement if doc.name == policy.document.name else doc)
        for key, doc in principal.group_policies.items()
    }
    return replace(principal, managed_policies=managed, group_policies=group)


class SetDefaultPolicyVersionRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        policies = sorted(account.managed_policies.values(), key=lambda policy: policy.name)
        roles = sorted(
            (principal for principal in account.principals.values() if principal.kind == "role"),
            key=lambda principal: principal.id,
        )

        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            candidates: list[Candidate] = []
            for policy in policies:
                if policy.is_aws_managed:
                    # AWS managed policies do not allow SetDefaultPolicyVersion.
                    continue
                non_default_versions = sorted(
                    (version_id, doc)
                    for version_id, doc in policy.versions.items()
                    if version_id != policy.default_version
                )
                if not non_default_versions:
                    continue
                arn = _policy_arn(account, policy)

                attachment = _attachment(principal, policy)
                if attachment is not None:
                    for version_id, version_doc in non_default_versions:
                        candidate = self._self_candidate(
                            account, principal, policy, attachment, arn, version_id, version_doc, context
                        )
                        if candidate is not None:
                            candidates.append(candidate)

                for role in roles:
                    if role.id == principal.id or policy.name not in role.managed_policies:
                        continue
                    for version_id, version_doc in non_default_versions:
                        candidate = self._role_candidate(
                            account, principal, role, policy, arn, version_id, version_doc, context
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
        version_id: str,
        version_doc: PolicyDocument,
        context: Mapping[str, Any] | None = None,
    ) -> Candidate | None:
        switch = evaluate(account, principal, "iam:SetDefaultPolicyVersion", arn, context)
        if switch.effect is Effect.DENY:
            return None
        escalated = _with_version(principal, policy, version_doc)
        post = evaluate(account, escalated, ADMIN_ACTION, ADMIN_RESOURCE, context)
        if post.effect is Effect.DENY:
            return None
        via = "attached directly" if attachment == "direct" else "attached through a group"
        steps = (
            Step(
                action="iam:SetDefaultPolicyVersion",
                resource=arn,
                decision=switch,
                description=(
                    f"Switch the default version of managed policy {policy.name} "
                    f"to existing version {version_id}"
                ),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=post,
                description=(
                    f"After version {version_id} becomes the default, {principal.id} is "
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
        version_id: str,
        version_doc: PolicyDocument,
        context: Mapping[str, Any] | None = None,
    ) -> Candidate | None:
        switch = evaluate(account, principal, "iam:SetDefaultPolicyVersion", arn, context)
        if switch.effect is Effect.DENY:
            return None
        escalated_role = _with_version(role, policy, version_doc)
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
                action="iam:SetDefaultPolicyVersion",
                resource=arn,
                decision=switch,
                description=(
                    f"Switch the default version of managed policy {policy.name} "
                    f"(attached to {role.id}) to existing version {version_id}"
                ),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=post,
                description=(
                    f"After version {version_id} becomes the default, {role.id} is admin-equivalent"
                ),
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
