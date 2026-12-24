"""Definitions of escalation targets.

Slice definition of "admin-equivalent": a principal whose effective identity
policies (including any permission boundary) allow the wildcard action ``*`` on
the wildcard resource ``*``. A broader probe list is future work; see
docs/design.md.
"""

from __future__ import annotations

from .evaluator import Effect, evaluate
from .models import Account, Principal

ADMIN_ACTION = "*"
ADMIN_RESOURCE = "*"


def is_privileged(account: Account, identity: Principal) -> bool:
    """Return True when the evaluator confirms ADMIN_ACTION on ADMIN_RESOURCE."""
    decision = evaluate(account, identity, ADMIN_ACTION, ADMIN_RESOURCE)
    return decision.effect is Effect.ALLOW


def privileged_ids(account: Account) -> set[str]:
    return {principal.id for principal in account.principals.values() if is_privileged(account, principal)}
