"""Condition evaluation with three-valued logic (TRUE / FALSE / UNKNOWN).

Supported operators:

- ``StringEquals`` / ``StringNotEquals`` — exact, case-sensitive string match.
- ``StringLike`` / ``StringNotLike`` — IAM wildcard match (``*`` and ``?``).
- ``ArnEquals`` / ``ArnLike`` / ``ArnNotEquals`` / ``ArnNotLike`` — ARN match;
  wildcards are honoured in the positive operators (an ARN is matched as a
  single string, not per component); ``ArnNot*`` are the negated forms.
- ``Bool`` — ``"true"`` / ``"false"`` comparison (case-insensitive).
- ``Null`` — presence check: ``"true"`` means the key must be absent,
  ``"false"`` means it must be present.
- ``NumericEquals`` / ``NumericNotEquals`` / ``NumericLessThan`` /
  ``NumericLessThanEquals`` / ``NumericGreaterThan`` /
  ``NumericGreaterThanEquals`` — numeric comparison (decimal numbers).
- ``DateEquals`` / ``DateNotEquals`` / ``DateLessThan`` /
  ``DateLessThanEquals`` / ``DateGreaterThan`` / ``DateGreaterThanEquals`` —
  date comparison; values may be ISO-8601 timestamps/dates or epoch seconds.
- ``IpAddress`` / ``NotIpAddress`` — IPv4/IPv6 address or CIDR containment.

Modifiers (may be combined, e.g. ``ForAllValues:StringLikeIfExists``):

- ``ForAnyValue:`` — at least one request-context value for the key satisfies
  the base operator.
- ``ForAllValues:`` — every request-context value for the key satisfies the
  base operator (vacuously true for an empty value set).
- ``...IfExists`` — if the key is absent from the request, the condition is
  TRUE; otherwise the base operator is evaluated normally.

Block semantics: all operators and all keys in a ``Condition`` block are
AND-combined. Multiple values for one key are OR-combined for positive
operators, and must *all* fail to match for negated operators. Missing context
keys:

- with ``missing_is_false=True`` (the context is a complete description of a
  hypothetical request, as used by the trust-exposure probe), a key absent from
  the context is absent from the request: the condition is FALSE (except
  ``Null``, which checks presence, ``...IfExists``, which is TRUE, and
  ``ForAllValues:``, which is vacuously TRUE);
- otherwise (default; the supplied context is partial), the outcome is UNKNOWN
  because the real request's value cannot be known.

Unsupported operators or unparseable numeric/date/IP values yield UNKNOWN.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from enum import Enum
from ipaddress import ip_address, ip_network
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


STRING_OPERATORS = frozenset(
    {"StringEquals", "StringNotEquals", "StringLike", "StringNotLike"}
)
ARN_OPERATORS = frozenset({"ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"})
NUMERIC_OPERATORS = frozenset(
    {
        "NumericEquals",
        "NumericNotEquals",
        "NumericLessThan",
        "NumericLessThanEquals",
        "NumericGreaterThan",
        "NumericGreaterThanEquals",
    }
)
DATE_OPERATORS = frozenset(
    {
        "DateEquals",
        "DateNotEquals",
        "DateLessThan",
        "DateLessThanEquals",
        "DateGreaterThan",
        "DateGreaterThanEquals",
    }
)
IP_OPERATORS = frozenset({"IpAddress", "NotIpAddress"})
SUPPORTED_BASE_OPERATORS = (
    STRING_OPERATORS
    | ARN_OPERATORS
    | NUMERIC_OPERATORS
    | DATE_OPERATORS
    | IP_OPERATORS
    | frozenset({"Bool", "Null"})
)
# Backwards-compatible name used in docs/tests.
SUPPORTED_OPERATORS = SUPPORTED_BASE_OPERATORS

_NEGATED = frozenset(
    {
        "StringNotEquals",
        "StringNotLike",
        "ArnNotEquals",
        "ArnNotLike",
        "NumericNotEquals",
        "DateNotEquals",
        "NotIpAddress",
    }
)
_LIKE = frozenset(
    {"StringLike", "StringNotLike", "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"}
)
_SET_PREFIXES = ("ForAnyValue:", "ForAllValues:")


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


def _parse_operator(operator: str) -> tuple[str | None, str, bool] | None:
    """Split an IAM condition operator into (set_operator, base, if_exists)."""
    name = operator
    set_operator: str | None = None
    for prefix in _SET_PREFIXES:
        if name.startswith(prefix):
            set_operator = prefix[:-1]
            name = name[len(prefix):]
            break
    if_exists = False
    if name.endswith("IfExists") and name[:-8]:
        if_exists = True
        name = name[:-8]
    if name not in SUPPORTED_BASE_OPERATORS:
        return None
    return set_operator, name, if_exists


def _single_match(base: str, pattern: str, value: str) -> bool:
    if base in _LIKE:
        return iam_glob(pattern, value)
    if base == "Bool":
        return pattern.lower() == value.lower()
    return pattern == value  # StringEquals, StringNotEquals


def _parse_decimal(value: str) -> Decimal | None:
    try:
        return Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None


def _parse_date(value: str) -> datetime | None:
    text = str(value).strip()
    if not text:
        return None
    # Epoch seconds (optionally fractional) are accepted by IAM date operators.
    try:
        seconds = Decimal(text)
    except InvalidOperation:
        seconds = None
    if seconds is not None:
        try:
            return datetime.fromtimestamp(float(seconds), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            day = date.fromisoformat(text)
        except ValueError:
            return None
        return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_ip(value: str):
    try:
        return ip_address(str(value).strip())
    except ValueError:
        return None


def _parse_network(pattern: str):
    try:
        return ip_network(str(pattern).strip(), strict=False)
    except ValueError:
        return None


def _compare(base: str, pattern: str, value: str) -> Truth:
    """Compare one policy value (pattern) against one context value."""
    if base in STRING_OPERATORS or base in ARN_OPERATORS or base == "Bool":
        matched = _single_match(base, pattern, value)
        if base in _NEGATED:
            return Truth.FALSE if matched else Truth.TRUE
        return Truth.TRUE if matched else Truth.FALSE

    if base in NUMERIC_OPERATORS:
        # The request-context value is compared against the policy threshold.
        left = _parse_decimal(value)
        right = _parse_decimal(pattern)
        if left is None or right is None:
            return Truth.UNKNOWN
        if base == "NumericEquals":
            result = left == right
        elif base == "NumericNotEquals":
            result = left != right
        elif base == "NumericLessThan":
            result = left < right
        elif base == "NumericLessThanEquals":
            result = left <= right
        elif base == "NumericGreaterThan":
            result = left > right
        else:  # NumericGreaterThanEquals
            result = left >= right
        if base == "NumericNotEquals":
            return Truth.TRUE if result else Truth.FALSE
        return Truth.TRUE if result else Truth.FALSE

    if base in DATE_OPERATORS:
        # The request-context timestamp is compared against the policy value.
        left = _parse_date(value)
        right = _parse_date(pattern)
        if left is None or right is None:
            return Truth.UNKNOWN
        if base == "DateEquals":
            result = left == right
        elif base == "DateNotEquals":
            result = left != right
        elif base == "DateLessThan":
            result = left < right
        elif base == "DateLessThanEquals":
            result = left <= right
        elif base == "DateGreaterThan":
            result = left > right
        else:  # DateGreaterThanEquals
            result = left >= right
        return Truth.TRUE if result else Truth.FALSE

    if base in IP_OPERATORS:
        address = _parse_ip(value)
        network = _parse_network(pattern)
        if address is None or network is None:
            return Truth.UNKNOWN
        try:
            contained = address.version == network.version and address in network
        except TypeError:
            contained = False
        if base == "IpAddress":
            return Truth.TRUE if contained else Truth.FALSE
        return Truth.FALSE if contained else Truth.TRUE

    return Truth.UNKNOWN


def _match_patterns(base: str, patterns: tuple[str, ...], value: str) -> Truth:
    """Apply one base operator (with its value list) to one context value."""
    results = [_compare(base, pattern, value) for pattern in patterns]
    if base in _NEGATED:
        # Negated operator: FALSE if any pattern matches, TRUE if none match
        # (and every comparison was decidable).
        if any(result is Truth.FALSE for result in results):
            return Truth.FALSE
        if any(result is Truth.UNKNOWN for result in results):
            return Truth.UNKNOWN
        return Truth.TRUE
    # Positive operator: TRUE if any pattern matches.
    if any(result is Truth.TRUE for result in results):
        return Truth.TRUE
    if any(result is Truth.UNKNOWN for result in results):
        return Truth.UNKNOWN
    return Truth.FALSE


def _eval_key(
    set_operator: str | None,
    base: str,
    if_exists: bool,
    key: str,
    raw: Any,
    context: Mapping[str, Any],
    missing_is_false: bool,
) -> tuple[Truth, str]:
    patterns = _policy_values(raw)
    if not patterns:
        return Truth.UNKNOWN, "empty value list"
    lookup = key.lower()

    if base == "Null" and set_operator is None:
        wants_absent = patterns[0].lower() == "true"
        if any(p.lower() not in ("true", "false") for p in patterns):
            return Truth.UNKNOWN, "Null expects 'true' or 'false'"
        present = lookup in context
        if not present and not missing_is_false:
            if if_exists:
                return Truth.TRUE, "key absent (IfExists)"
            return Truth.UNKNOWN, "cannot determine whether the key is present in the request"
        truth = Truth.TRUE if (not present) == wants_absent else Truth.FALSE
        return truth, f"key {'absent' if not present else 'present'}"

    if lookup not in context:
        if if_exists:
            if missing_is_false:
                return Truth.TRUE, "key absent (IfExists)"
            return Truth.UNKNOWN, "key may be absent or present (IfExists); no value in the evaluation context"
        if not missing_is_false:
            return Truth.UNKNOWN, "no value for this key in the evaluation context"
        if set_operator == "ForAllValues":
            return Truth.TRUE, "key not present in the request (ForAllValues over an empty set)"
        return Truth.FALSE, "key not present in the request"

    ctx_values = _context_values(context[lookup])

    if set_operator is None:
        # Fold the policy value list against the (possibly multi-valued) key.
        outcomes = [_match_patterns(base, patterns, value) for value in ctx_values]
        if not outcomes:
            return Truth.FALSE, "empty value set"
        if base in _NEGATED:
            # Every request value must fail to match for the negated operator.
            if any(o is Truth.FALSE for o in outcomes):
                return Truth.FALSE, "value matched"
            if any(o is Truth.UNKNOWN for o in outcomes):
                return Truth.UNKNOWN, "value could not be compared"
            return Truth.TRUE, "no value matched"
        if any(o is Truth.TRUE for o in outcomes):
            return Truth.TRUE, "value matched"
        if any(o is Truth.UNKNOWN for o in outcomes):
            return Truth.UNKNOWN, "value could not be compared"
        return Truth.FALSE, "no value matched"

    outcomes = [_match_patterns(base, patterns, value) for value in ctx_values]
    if set_operator == "ForAnyValue":
        if any(o is Truth.TRUE for o in outcomes):
            return Truth.TRUE, "at least one request value matched"
        if any(o is Truth.UNKNOWN for o in outcomes):
            return Truth.UNKNOWN, "request value could not be compared"
        return Truth.FALSE, "no request value matched"

    # ForAllValues
    if any(o is Truth.FALSE for o in outcomes):
        return Truth.FALSE, "a request value did not match"
    if any(o is Truth.UNKNOWN for o in outcomes):
        return Truth.UNKNOWN, "request value could not be compared"
    return Truth.TRUE, "all request values matched"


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
        parsed = _parse_operator(operator)
        if parsed is None:
            unknown_notes.append(f"{operator}: unsupported condition operator")
            continue
        set_operator, base, if_exists = parsed
        if not isinstance(block, Mapping):
            unknown_notes.append(f"{operator}: malformed condition block")
            continue
        for key, raw in block.items():
            truth, note = _eval_key(set_operator, base, if_exists, key, raw, norm_context, missing_is_false)
            if truth is Truth.FALSE:
                return ConditionOutcome(Truth.FALSE, f"{operator} {key}: {note}")
            if truth is Truth.UNKNOWN:
                unknown_notes.append(f"{operator} {key}: {note}")

    if unknown_notes:
        return ConditionOutcome(Truth.UNKNOWN, "; ".join(unknown_notes))
    return ConditionOutcome(Truth.TRUE)
