"""IAM wildcard matching helpers.

IAM patterns support only ``*`` (zero or more characters) and ``?`` (exactly
one character). ``fnmatch`` is deliberately not used because it treats
``[seq]`` as a character class and gives backslash special meaning.
"""

from __future__ import annotations

from functools import lru_cache
import re


@lru_cache(maxsize=8192)
def _compile_glob(pattern: str) -> re.Pattern[str]:
    parts: list[str] = []
    for ch in pattern:
        if ch == "*":
            parts.append(".*")
        elif ch == "?":
            parts.append(".")
        else:
            parts.append(re.escape(ch))
    return re.compile("".join(parts), re.DOTALL)


def iam_glob(pattern: str, value: str) -> bool:
    """Return True when ``value`` matches the IAM pattern (case-sensitive)."""
    return _compile_glob(pattern).fullmatch(value) is not None


def action_matches(pattern: str, action: str) -> bool:
    """Match an IAM action pattern against an action name (case-insensitive)."""
    return iam_glob(pattern.lower(), action.lower())


def arn_account(arn: str) -> str | None:
    """Return the account-ID field of an ARN, or None when it is absent."""
    parts = arn.split(":")
    if len(parts) >= 6 and parts[0] == "arn":
        return parts[4] or None
    return None
