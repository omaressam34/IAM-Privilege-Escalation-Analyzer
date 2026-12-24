"""Rule interface."""

from __future__ import annotations

from typing import Protocol

from ..graph import RuleResult
from ..models import Account


class Rule(Protocol):
    id: str
    title: str
    severity: str
    remediation: str

    def evaluate(self, account: Account) -> RuleResult: ...
