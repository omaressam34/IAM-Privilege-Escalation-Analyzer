"""PE-ATTACH-POLICY: attach AdministratorAccess to gain admin-equivalent permissions.

``iam:AttachUserPolicy``, ``iam:AttachGroupPolicy`` and ``iam:AttachRolePolicy``
attach a managed policy to a user, group or role. The AWS managed policy
``arn:aws:iam::aws:policy/AdministratorAccess`` allows ``*`` on ``*``, so a
principal with one of these actions on an identity it can use can make itself
admin-equivalent:

- ``AttachUserPolicy`` on the caller's own user ARN (users only);
- ``AttachGroupPolicy`` on a group the caller belongs to (users only);
- ``AttachRolePolicy`` on the caller's own role ARN (role self-escalation), or
  on another role the caller may assume (identity allow for ``sts:AssumeRole``
  plus trust allow).

For each candidate the rule checks the attach call with the evaluator, then
adds a synthetic ``AdministratorAccess`` document to a copy of the affected
principal and probes ``*`` on ``*`` through the same evaluator — permission
boundaries and explicit denies still apply. A definite DENY disqualifies the
candidate; no DENY with at least one UNKNOWN yields an unconfirmed edge.
Confirmed edges point to the virtual terminal node ``admin-equivalent``.

Roles that are already admin-equivalent are skipped: attaching
``AdministratorAccess`` adds nothing, and assuming them is already covered by
``PE-ASSUME-ROLE``.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ..evaluator import Decision, Effect, evaluate, principal_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..loader import parse_policy
from ..models import Account, PolicyDocument, Principal
from ..targets import ADMIN_ACTION, ADMIN_EQUIVALENT, ADMIN_RESOURCE, is_privileged

RULE_ID = "PE-ATTACH-POLICY"
RULE_TITLE = "Attach AdministratorAccess to yourself, your group, or a role you can assume"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:AttachUserPolicy, iam:AttachGroupPolicy and iam:AttachRolePolicy "
    "(including wildcards such as iam:Attach*Policy) to administrators. Do not let a "
    "principal attach managed policies to itself, to groups it belongs to, or to roles "
    "it can assume; where delegation is required, scope the action to specific low-impact "
    "policies with aws:PolicyARN conditions, and use permission boundaries / SCPs to cap "
    "effective permissions."
)

ADMINISTRATOR_ACCESS_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

_ADMIN_POLICY: PolicyDocument = parse_policy(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AdministratorAccess",
                "Effect": "Allow",
                "Action": ADMIN_ACTION,
                "Resource": ADMIN_RESOURCE,
            }
        ],
    },
    "attached:AdministratorAccess",
)

Candidate = tuple[bool, tuple[Step, ...]]


def _group_arn(account: Account, group: str) -> str:
    return f"arn:aws:iam::{account.account_id}:group/{group}"


def _with_admin_user(principal: Principal) -> Principal:
    return replace(
        principal,
        managed_policies={**principal.managed_policies, ADMINISTRATOR_ACCESS_ARN: _ADMIN_POLICY},
    )


def _with_admin_group(principal: Principal, group: str) -> Principal:
    key = f"group:{group}:{ADMINISTRATOR_ACCESS_ARN}"
    return replace(
        principal,
        group_policies={**principal.group_policies, key: _ADMIN_POLICY},
    )


def _with_admin_role(role: Principal) -> Principal:
    return replace(
        role,
        managed_policies={**role.managed_policies, ADMINISTRATOR_ACCESS_ARN: _ADMIN_POLICY},
    )


class AttachPolicyRule:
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
            key=lambda principal: principal.id,
        )
        # Roles that are not yet admin-equivalent and would become admin-equivalent
        # after AdministratorAccess is attached (probe computed once per role).
        role_probes: dict[str, Decision] = {}
        for role in roles:
            if is_privileged(account, role, context):
                continue
            post = evaluate(account, _with_admin_role(role), ADMIN_ACTION, ADMIN_RESOURCE, context)
            if post.effect is not Effect.DENY:
                role_probes[role.id] = post

        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            candidates: list[Candidate] = []
            if principal.kind == "user":
                candidate = _user_candidate(account, principal, context)
                if candidate is not None:
                    candidates.append(candidate)
                for group in sorted(set(principal.groups)):
                    candidate = _group_candidate(account, principal, group, context)
                    if candidate is not None:
                        candidates.append(candidate)
            for role in roles:
                post = role_probes.get(role.id)
                if post is None:
                    continue
                if role.id == principal.id:
                    candidate = _role_self_candidate(account, principal, role, post, context)
                else:
                    candidate = _role_assume_candidate(account, principal, role, post, context)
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


def _user_candidate(
    account: Account, principal: Principal, context: Mapping[str, Any] | None = None
) -> Candidate | None:
    decision = evaluate(account, principal, "iam:AttachUserPolicy", principal.arn, context)
    if decision.effect is Effect.DENY:
        return None
    post = evaluate(account, _with_admin_user(principal), ADMIN_ACTION, ADMIN_RESOURCE, context)
    if post.effect is Effect.DENY:
        return None
    steps = (
        Step(
            action="iam:AttachUserPolicy",
            resource=principal.arn,
            decision=decision,
            description=f"Attach {ADMINISTRATOR_ACCESS_ARN} to {principal.id}",
        ),
        Step(
            action=ADMIN_ACTION,
            resource=ADMIN_RESOURCE,
            decision=post,
            description=f"After AdministratorAccess is attached to {principal.id}, it is admin-equivalent",
        ),
    )
    return (all(step.decision.allowed for step in steps), steps)


def _group_candidate(
    account: Account,
    principal: Principal,
    group: str,
    context: Mapping[str, Any] | None = None,
) -> Candidate | None:
    arn = _group_arn(account, group)
    decision = evaluate(account, principal, "iam:AttachGroupPolicy", arn, context)
    if decision.effect is Effect.DENY:
        return None
    post = evaluate(account, _with_admin_group(principal, group), ADMIN_ACTION, ADMIN_RESOURCE, context)
    if post.effect is Effect.DENY:
        return None
    steps = (
        Step(
            action="iam:AttachGroupPolicy",
            resource=arn,
            decision=decision,
            description=f"Attach {ADMINISTRATOR_ACCESS_ARN} to group {group}",
        ),
        Step(
            action=ADMIN_ACTION,
            resource=ADMIN_RESOURCE,
            decision=post,
            description=(
                f"After AdministratorAccess is attached to group {group}, "
                f"{principal.id} is admin-equivalent"
            ),
        ),
    )
    return (all(step.decision.allowed for step in steps), steps)


def _role_self_candidate(
    account: Account,
    principal: Principal,
    role: Principal,
    post: Decision,
    context: Mapping[str, Any] | None = None,
) -> Candidate | None:
    decision = evaluate(account, principal, "iam:AttachRolePolicy", role.arn, context)
    if decision.effect is Effect.DENY:
        return None
    steps = (
        Step(
            action="iam:AttachRolePolicy",
            resource=role.arn,
            decision=decision,
            description=f"Attach {ADMINISTRATOR_ACCESS_ARN} to {role.id}",
        ),
        Step(
            action=ADMIN_ACTION,
            resource=ADMIN_RESOURCE,
            decision=post,
            description=f"After AdministratorAccess is attached to {role.id}, it is admin-equivalent",
        ),
    )
    return (all(step.decision.allowed for step in steps), steps)


def _role_assume_candidate(
    account: Account,
    principal: Principal,
    role: Principal,
    post: Decision,
    context: Mapping[str, Any] | None = None,
) -> Candidate | None:
    decision = evaluate(account, principal, "iam:AttachRolePolicy", role.arn, context)
    if decision.effect is Effect.DENY:
        return None
    identity_assume = evaluate(account, principal, "sts:AssumeRole", role.arn, context)
    if identity_assume.effect is Effect.DENY:
        return None
    trust = principal_can_assume(account, role, principal, context)
    if trust.effect is Effect.DENY:
        return None
    steps = (
        Step(
            action="iam:AttachRolePolicy",
            resource=role.arn,
            decision=decision,
            description=f"Attach {ADMINISTRATOR_ACCESS_ARN} to {role.id}",
        ),
        Step(
            action=ADMIN_ACTION,
            resource=ADMIN_RESOURCE,
            decision=post,
            description=f"After AdministratorAccess is attached to {role.id}, it is admin-equivalent",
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
