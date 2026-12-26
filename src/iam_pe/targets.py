"""Definitions of escalation targets.

Slice definition of "admin-equivalent": a principal whose effective identity
policies (including any permission boundary) allow the wildcard action ``*`` on
the wildcard resource ``*``. A broader probe list is future work; see
docs/design.md.
"""

from __future__ import annotations

from typing import Any, Mapping

from .evaluator import Effect, evaluate
from .models import Account, Principal

ADMIN_ACTION = "*"
ADMIN_RESOURCE = "*"

# Virtual terminal node for self-escalation findings: the source principal itself
# gains admin-equivalent permissions (e.g. by rewriting a policy attached to it).
# It is not a principal ID and can never collide with ``user:...`` / ``role:...``.
ADMIN_EQUIVALENT = "admin-equivalent"


def is_privileged(
    account: Account,
    identity: Principal,
    context: Mapping[str, Any] | None = None,
) -> bool:
    """Return True when the evaluator confirms ADMIN_ACTION on ADMIN_RESOURCE."""
    decision = evaluate(account, identity, ADMIN_ACTION, ADMIN_RESOURCE, context)
    return decision.effect is Effect.ALLOW


def privileged_ids(account: Account, context: Mapping[str, Any] | None = None) -> set[str]:
    return {
        principal.id
        for principal in account.principals.values()
        if is_privileged(account, principal, context)
    }


def escalation_targets(account: Account, context: Mapping[str, Any] | None = None) -> set[str]:
    """Node IDs that terminate an escalation path.

    Currently privileged principals plus the virtual ``admin-equivalent`` sink
    used by rules whose source principal becomes admin-equivalent itself.
    """
    return privileged_ids(account, context) | {ADMIN_EQUIVALENT}
