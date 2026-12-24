"""Implemented escalation rules and the rule runner."""

from __future__ import annotations

from ..graph import RuleResult
from ..models import Account
from .base import Rule
from .passrole_lambda import PassRoleLambdaRule

RULES: tuple[Rule, ...] = (PassRoleLambdaRule(),)


def run_rules(account: Account) -> RuleResult:
    combined = RuleResult()
    for rule in RULES:
        result = rule.evaluate(account)
        combined.edges.extend(result.edges)
        combined.unconfirmed.extend(result.unconfirmed)
    return combined
