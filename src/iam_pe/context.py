"""Parse CLI evaluation-context inputs for IAM condition keys.

Two sources can be combined:

- ``--context key=value`` (repeatable): the value is kept as a string. Repeating
  the same key produces a multi-valued context entry (a list of strings).
- ``--context-file path.json``: a JSON object mapping condition keys to a
  string, number, boolean, or an array of those scalars. Explicit ``--context``
  values override a key from the file.

Values are converted to strings by the condition evaluator (booleans become
``"true"``/``"false"``). Keys not supplied remain unknown to the evaluator, so
conditions depending on them stay UNKNOWN unless the context is complete.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

Scalar = str | int | float | bool


class ContextError(ValueError):
    """Raised when CLI context input is malformed."""


def _is_scalar(value: Any) -> bool:
    return isinstance(value, (str, int, float, bool)) and value is not None


def _validate_entry(key: Any, value: Any, where: str) -> Scalar | list[Scalar]:
    if not isinstance(key, str) or not key.strip():
        raise ContextError(f"{where}: condition keys must be non-empty strings")
    if isinstance(value, list):
        if not value or not all(_is_scalar(item) for item in value):
            raise ContextError(
                f"{where}: value for {key!r} must be a non-empty array of strings, numbers or booleans"
            )
        return list(value)
    if not _is_scalar(value):
        raise ContextError(
            f"{where}: value for {key!r} must be a string, number, boolean or an array of those"
        )
    return value


def load_context_file(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ContextError(f"{path}: cannot read context file: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ContextError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ContextError(f"{path}: context file must contain a JSON object")
    context: dict[str, Any] = {}
    for key, value in data.items():
        context[key] = _validate_entry(key, value, str(path))
    return context


def parse_context_assignments(values: list[str] | tuple[str, ...]) -> dict[str, Any]:
    grouped: dict[str, list[str]] = {}
    for raw in values:
        if "=" not in raw:
            raise ContextError(f"invalid --context value {raw!r}: expected KEY=VALUE")
        key, value = raw.split("=", 1)
        key = key.strip()
        if not key:
            raise ContextError(f"invalid --context value {raw!r}: key must not be empty")
        grouped.setdefault(key, []).append(value)
    context: dict[str, Any] = {}
    for key, items in grouped.items():
        context[key] = items[0] if len(items) == 1 else items
    return context


def build_context(
    assignments: list[str] | tuple[str, ...] = (),
    context_file: str | None = None,
) -> dict[str, Any]:
    context: dict[str, Any] = {}
    if context_file:
        context.update(load_context_file(context_file))
    context.update(parse_context_assignments(assignments))
    return context
