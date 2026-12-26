"""Rule interface."""

from __future__ import annotations

from typing import Any, Mapping, Protocol

from ..graph import RuleResult
from ..models import Account


class Rule(Protocol):
    id: str
    title: str
    severity: str
    remediation: str

    def evaluate(
        self, account: Account, context: Mapping[str, Any] | None = None
    ) -> RuleResult: ...
