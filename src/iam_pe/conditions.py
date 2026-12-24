"""Condition evaluation with three-valued logic.

No condition operators are implemented in the current slice. Any non-empty
``Condition`` block therefore evaluates to ``UNKNOWN`` instead of being treated
as satisfied. Operators are added here on demand, driven by corpus scenarios.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping


class Truth(Enum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ConditionOutcome:
    truth: Truth
    summary: str = ""


def evaluate_condition(condition: Mapping[str, Any] | None, context: Mapping[str, Any]) -> ConditionOutcome:
    """Evaluate a statement's ``Condition`` block against a request context."""
    del context  # no supported operator reads the context yet
    if not condition:
        return ConditionOutcome(Truth.TRUE)

    unresolved: list[str] = []
    for operator, block in condition.items():
        if not isinstance(block, dict):
            unresolved.append(f"{operator} (malformed condition block)")
            continue
        for key in block:
            unresolved.append(f"{operator} {key}")
    return ConditionOutcome(Truth.UNKNOWN, "unsupported condition(s): " + ", ".join(unresolved))
