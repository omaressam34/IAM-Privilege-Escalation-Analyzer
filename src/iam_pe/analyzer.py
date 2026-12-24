"""High-level analysis pipeline: snapshot -> findings report."""

from __future__ import annotations

from typing import Any

from .graph import find_paths
from .models import Account
from .report import build_report
from .rules import run_rules
from .targets import escalation_targets


def analyze_account(account: Account, *, max_paths: int = 50) -> dict[str, Any]:
    """Run every rule, search for escalation paths, and build a report."""
    result = run_rules(account)
    paths = find_paths(result.edges, escalation_targets(account), max_paths=max_paths)
    return build_report(account.name, paths, result.unconfirmed)
