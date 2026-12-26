"""PE-ADD-USER-TO-GROUP: add yourself to a group that grants admin-equivalent permissions.

``iam:AddUserToGroup`` adds a user to an IAM group. The resource checked by
IAM is the group ARN (the user name is a request parameter, not a resource).
A user that may add itself to a group inherits the group's inline and managed
policies; if that makes the user admin-equivalent, it is an escalation.

Only users are candidates: roles cannot be members of IAM groups. Groups the
caller already belongs to are skipped (adding an existing member again is a
no-op; if the group already made the caller admin-equivalent, the caller is a
privileged source and path search ignores it anyway).

For each candidate the rule checks the ``AddUserToGroup`` call with the
evaluator, then adds the group's policies to a copy of the user (under
``group:<name>:<policy>`` keys in ``group_policies``, exactly as the loader
does) and probes ``*`` on ``*`` through the same evaluator — permission
boundaries and explicit denies still apply. A definite DENY disqualifies the
candidate; no DENY with at least one UNKNOWN yields an unconfirmed edge.
Confirmed edges point to the virtual terminal node ``admin-equivalent``.
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ..evaluator import Effect, evaluate
from ..graph import Edge, RuleResult, Step, UnconfirmedEdge
from ..models import Account, PolicyDocument, Principal
from ..targets import ADMIN_ACTION, ADMIN_EQUIVALENT, ADMIN_RESOURCE

RULE_ID = "PE-ADD-USER-TO-GROUP"
RULE_TITLE = "Add yourself to a group that grants admin-equivalent permissions"
RULE_SEVERITY = "high"
RULE_REMEDIATION = (
    "Restrict iam:AddUserToGroup (and iam:RemoveUserFromGroup) to administrators. Do not "
    "grant it on groups whose attached policies are admin-equivalent, and keep group "
    "policies least-privilege; use permission boundaries / SCPs to cap effective permissions."
)

Candidate = tuple[bool, tuple[Step, ...]]


def _group_arn(account: Account, group: str) -> str:
    return f"arn:aws:iam::{account.account_id}:group/{group}"


def _with_group_membership(
    principal: Principal, group: str, group_policies: dict[str, PolicyDocument]
) -> Principal:
    added = {f"group:{group}:{name}": doc for name, doc in group_policies.items()}
    return replace(principal, group_policies={**principal.group_policies, **added})


class AddUserToGroupRule:
    id = RULE_ID
    title = RULE_TITLE
    severity = RULE_SEVERITY
    remediation = RULE_REMEDIATION

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult:
        result = RuleResult()
        for principal in sorted(account.principals.values(), key=lambda item: item.id):
            if principal.kind != "user":
                continue
            candidates: list[Candidate] = []
            memberships = set(principal.groups)
            for group_name in sorted(account.groups):
                if group_name in memberships:
                    continue
                group = account.groups[group_name]
                arn = _group_arn(account, group_name)
                decision = evaluate(account, principal, "iam:AddUserToGroup", arn, context)
                if decision.effect is Effect.DENY:
                    continue
                member = _with_group_membership(principal, group_name, group.policies)
                post = evaluate(account, member, ADMIN_ACTION, ADMIN_RESOURCE, context)
                if post.effect is Effect.DENY:
                    continue
                steps = (
                    Step(
                        action="iam:AddUserToGroup",
                        resource=arn,
                        decision=decision,
                        description=f"Add {principal.id} to group {group_name}",
                    ),
                    Step(
                        action=ADMIN_ACTION,
                        resource=ADMIN_RESOURCE,
                        decision=post,
                        description=(
                            f"After {principal.id} is added to group {group_name}, "
                            "it is admin-equivalent"
                        ),
                    ),
                )
                candidates.append((all(step.decision.allowed for step in steps), steps))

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
