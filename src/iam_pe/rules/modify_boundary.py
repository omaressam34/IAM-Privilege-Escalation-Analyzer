"""PE-MODIFY-PERMISSIONS-BOUNDARY: remove or relax a permission boundary.

A permission boundary caps the effective permissions of an IAM user or role.
``iam:PutUserPermissionsBoundary`` / ``iam:PutRolePermissionsBoundary`` replace
the boundary, and ``iam:DeleteUserPermissionsBoundary`` /
``iam:DeleteRolePermissionsBoundary`` remove it. A principal that can change a
restrictive boundary into a permissive one (``Allow * on *``) or delete it
gains the permissions its identity policies already grant without the cap.

Candidates for each caller ``P``:

- **self-escalation**: ``P`` is a user and ``P`` may call
  ``PutUserPermissionsBoundary`` or ``DeleteUserPermissionsBoundary`` on its
  own ARN, or ``P`` is a role and may call ``PutRolePermissionsBoundary`` or
  ``DeleteRolePermissionsBoundary`` on its own ARN;
- **assumable role**: another role ``R`` that is not currently admin-equivalent
  but would become admin-equivalent after its boundary is replaced or deleted,
  when ``P`` may change ``R``'s boundary and may assume ``R`` (identity allow
  for ``sts:AssumeRole`` plus trust allow).

For ``Delete*`` actions the target must currently have a permission boundary.
For each candidate the boundary action is evaluated first, then the affected
principal is probed for ``*`` on ``*`` with the permissive boundary (Put) or no
boundary (Delete). Explicit denies in identity policies and other restrictions
still apply. A definite DENY in any step disqualifies the candidate; no DENY
with at least one UNKNOWN yields an unconfirmed edge. Confirmed edges point to
the virtual terminal node ``admin-equivalent``.

Changing another user's boundary is not by itself an escalation for the caller
(the caller cannot act as that user), so it is not modeled here; it is covered
indirectly when the target user or role itself has a self-escalation edge.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ..evaluator import Decision, Effect, evaluate, principal_can_assume
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..loader import parse_policy
from ..models import Account, PolicyDocument, Principal
from ..targets import ADMIN_ACTION, ADMIN_EQUIVALENT, ADMIN_RESOURCE, is_privileged

RULE_ID = "PE-MODIFY-PERMISSIONS-BOUNDARY"
RULE_TITLE = "Modify a permissions boundary to gain admin-equivalent permissions"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:PutUserPermissionsBoundary, iam:DeleteUserPermissionsBoundary, "
    "iam:PutRolePermissionsBoundary and iam:DeleteRolePermissionsBoundary (including "
    "wildcards such as iam:*PermissionsBoundary) to administrators. Do not let a "
    "principal change the boundary of itself or of roles it can assume; keep a "
    "restrictive boundary managed by a separate administrative role."
)

_PERMISSIVE_BOUNDARY: PolicyDocument = parse_policy(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PermissiveBoundary",
                "Effect": "Allow",
                "Action": ADMIN_ACTION,
                "Resource": ADMIN_RESOURCE,
            }
        ],
    },
    "boundary:permissive",
)

Candidate = tuple[bool, tuple[Step, ...]]

# (action, replace_with_permissive_boundary) in deterministic order.
_USER_ACTIONS = (
    ("iam:PutUserPermissionsBoundary", True),
    ("iam:DeleteUserPermissionsBoundary", False),
)
_ROLE_ACTIONS = (
    ("iam:PutRolePermissionsBoundary", True),
    ("iam:DeleteRolePermissionsBoundary", False),
)


def _post_state(principal: Principal, *, permissive: bool) -> Principal:
    return replace(principal, boundary=_PERMISSIVE_BOUNDARY if permissive else None)


class ModifyPermissionsBoundaryRule:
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

        # Post-change admin probes for roles that are not already admin-equivalent.
        role_probes: dict[tuple[str, bool], Decision] = {}
        for role in roles:
            if is_privileged(account, role, context):
                continue
            for _, permissive in _ROLE_ACTIONS:
                if not permissive and role.boundary is None:
                    continue
                post = evaluate(
                    account, _post_state(role, permissive=permissive), ADMIN_ACTION, ADMIN_RESOURCE, context
                )
                if post.effect is not Effect.DENY:
                    role_probes[(role.id, permissive)] = post

        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            candidates: list[Candidate] = []
            if not is_privileged(account, principal, context):
                actions = _USER_ACTIONS if principal.kind == "user" else _ROLE_ACTIONS
                for action, permissive in actions:
                    if not permissive and principal.boundary is None:
                        continue
                    candidate = self._self_candidate(
                        account, principal, action, permissive, context
                    )
                    if candidate is not None:
                        candidates.append(candidate)

            for role in roles:
                if role.id == principal.id:
                    continue
                for action, permissive in _ROLE_ACTIONS:
                    post = role_probes.get((role.id, permissive))
                    if post is None:
                        continue
                    if not permissive and role.boundary is None:
                        continue
                    candidate = self._role_candidate(
                        account, principal, role, action, permissive, post, context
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

    def _boundary_step_description(self, principal: Principal, action: str, permissive: bool) -> str:
        if permissive:
            return (
                f"Replace the permissions boundary of {principal.id} with a permissive "
                "policy allowing '*' on '*'"
            )
        return f"Delete the permissions boundary of {principal.id}"

    def _self_candidate(
        self,
        account: Account,
        principal: Principal,
        action: str,
        permissive: bool,
        context: Mapping[str, Any] | None,
    ) -> Candidate | None:
        decision = evaluate(account, principal, action, principal.arn, context)
        if decision.effect is Effect.DENY:
            return None
        post = evaluate(
            account, _post_state(principal, permissive=permissive), ADMIN_ACTION, ADMIN_RESOURCE, context
        )
        if post.effect is Effect.DENY:
            return None
        steps = (
            Step(
                action=action,
                resource=principal.arn,
                decision=decision,
                description=self._boundary_step_description(principal, action, permissive),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=post,
                description=(
                    f"After the permissions boundary is "
                    f"{'replaced' if permissive else 'deleted'}, {principal.id} is admin-equivalent"
                ),
            ),
        )
        return (all(step.decision.allowed for step in steps), steps)

    def _role_candidate(
        self,
        account: Account,
        principal: Principal,
        role: Principal,
        action: str,
        permissive: bool,
        post: Decision,
        context: Mapping[str, Any] | None,
    ) -> Candidate | None:
        decision = evaluate(account, principal, action, role.arn, context)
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
                action=action,
                resource=role.arn,
                decision=decision,
                description=self._boundary_step_description(role, action, permissive),
            ),
            Step(
                action=ADMIN_ACTION,
                resource=ADMIN_RESOURCE,
                decision=post,
                description=(
                    f"After the permissions boundary is "
                    f"{'replaced' if permissive else 'deleted'}, {role.id} is admin-equivalent"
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
