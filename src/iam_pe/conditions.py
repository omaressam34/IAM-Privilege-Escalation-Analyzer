"""Condition evaluation with three-valued logic (TRUE / FALSE / UNKNOWN).

Supported operators (added on demand, driven by corpus scenarios):

- ``StringEquals`` / ``StringNotEquals`` — exact, case-sensitive string match.
- ``StringLike`` / ``StringNotLike`` — IAM wildcard match (``*`` and ``?``).
- ``ArnEquals`` / ``ArnLike`` — ARN match; wildcards are honoured in both (the
  ARN is matched as a single string, not per-component).
- ``Bool`` — ``"true"`` / ``"false"`` comparison (case-insensitive).
- ``Null`` — presence check: ``"true"`` means the key must be absent,
  ``"false"`` means it must be present.

Block semantics: all operators and all keys in a ``Condition`` block are
AND-combined; multiple values for one key are OR-combined for positive
operators, and must *all* fail to match for negated operators. Missing context
keys:

- with ``missing_is_false=True`` (the context is a complete description of a
  hypothetical request, as used by the trust-exposure probe), a key absent from
  the context is absent from the request and the condition is FALSE (except
  ``Null``, which checks presence);
- otherwise (default; the evaluator has no request context), the outcome is
  UNKNOWN because the real request's value cannot be known.

Unsupported operators (``ForAnyValue:`` / ``ForAllValues:`` prefixes,
``...IfExists`` suffixes, or anything not listed) yield UNKNOWN.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping

from .matching import iam_glob


class Truth(Enum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ConditionOutcome:
    truth: Truth
    summary: str = ""


SUPPORTED_OPERATORS = frozenset(
    {
        "StringEquals",
        "StringNotEquals",
        "StringLike",
        "StringNotLike",
        "ArnEquals",
        "ArnLike",
        "Bool",
        "Null",
    }
)

_NEGATED = frozenset({"StringNotEquals", "StringNotLike"})
_LIKE = frozenset({"StringLike", "StringNotLike", "ArnEquals", "ArnLike"})


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _policy_values(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(_stringify(v) for v in raw)
    return (_stringify(raw),)


def _context_values(value: Any) -> tuple[str, ...]:
    if isinstance(value, (list, tuple, set)):
        return tuple(_stringify(v) for v in value)
    return (_stringify(value),)


def _single_match(operator: str, pattern: str, value: str) -> bool:
    if operator in _LIKE:
        return iam_glob(pattern, value)
    if operator == "Bool":
        return pattern.lower() == value.lower()
    return pattern == value  # StringEquals, StringNotEquals


def _eval_key(
    operator: str,
    key: str,
    raw: Any,
    context: Mapping[str, Any],
    missing_is_false: bool,
) -> tuple[Truth, str]:
    patterns = _policy_values(raw)
    if not patterns:
        return Truth.UNKNOWN, "empty value list"
    lookup = key.lower()

    if operator == "Null":
        wants_absent = patterns[0].lower() == "true"
        if any(p.lower() not in ("true", "false") for p in patterns):
            return Truth.UNKNOWN, "Null expects 'true' or 'false'"
        present = lookup in context
        if not present and not missing_is_false:
            return Truth.UNKNOWN, "cannot determine whether the key is present in the request"
        truth = Truth.TRUE if (not present) == wants_absent else Truth.FALSE
        return truth, f"key {'absent' if not present else 'present'}"

    if lookup not in context:
        if not missing_is_false:
            return Truth.UNKNOWN, "no value for this key in the evaluation context"
        return Truth.FALSE, "key not present in the request"

    ctx_values = _context_values(context[lookup])
    matched = any(_single_match(operator, p, c) for p in patterns for c in ctx_values)
    if operator in _NEGATED:
        return (Truth.FALSE if matched else Truth.TRUE), ("value matched" if matched else "no value matched")
    return (Truth.TRUE if matched else Truth.FALSE), ("value matched" if matched else "no value matched")


def evaluate_condition(
    condition: Mapping[str, Any] | None,
    context: Mapping[str, Any],
    *,
    missing_is_false: bool = False,
) -> ConditionOutcome:
    """Evaluate a statement's ``Condition`` block against a request context."""
    if not condition:
        return ConditionOutcome(Truth.TRUE)
    if not isinstance(condition, Mapping):
        return ConditionOutcome(Truth.UNKNOWN, "malformed Condition block")

    norm_context = {str(k).lower(): v for k, v in context.items()}
    unknown_notes: list[str] = []

    for operator, block in condition.items():
        if operator not in SUPPORTED_OPERATORS:
            unknown_notes.append(f"{operator}: unsupported condition operator")
            continue
        if not isinstance(block, Mapping):
            unknown_notes.append(f"{operator}: malformed condition block")
            continue
        for key, raw in block.items():
            truth, note = _eval_key(operator, key, raw, norm_context, missing_is_false)
            if truth is Truth.FALSE:
                return ConditionOutcome(Truth.FALSE, f"{operator} {key}: {note}")
            if truth is Truth.UNKNOWN:
                unknown_notes.append(f"{operator} {key}: {note}")

    if unknown_notes:
        return ConditionOutcome(Truth.UNKNOWN, "; ".join(unknown_notes))
    return ConditionOutcome(Truth.TRUE)
