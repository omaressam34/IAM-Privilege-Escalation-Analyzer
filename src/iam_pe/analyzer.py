"""High-level analysis pipeline: snapshot -> findings report."""

from __future__ import annotations

from typing import Any, Mapping

from .chokepoints import build_chokepoints
from .graph import find_paths
from .models import Account
from .report import build_report
from .rules import run_rules
from .targets import escalation_targets


def analyze_account(
    account: Account,
    *,
    max_paths: int = 50,
    context: Mapping[str, Any] | None = None,
    chokepoints: bool = False,
    include_unconfirmed: bool = False,
) -> dict[str, Any]:
    """Run every rule, search for escalation paths, and build a report.

    ``context`` optionally supplies values for IAM condition keys (for example
    ``{"aws:MultiFactorAuthPresent": "true"}``); keys not present in the
    context remain UNKNOWN unless a rule or trust probe supplies a complete
    request context. ``chokepoints`` adds the ranked enabler cut-set section;
    ``include_unconfirmed`` extends that section to unconfirmed paths.
    """
    result = run_rules(account, context=context)
    paths = find_paths(result.edges, escalation_targets(account, context), max_paths=max_paths)
    report = build_report(account.name, paths, result.unconfirmed, context=context)
    if chokepoints:
        analysis = build_chokepoints(report, include_unconfirmed=include_unconfirmed)
        report["chokepoints"] = analysis["chokepoints"]
        report["chokepoint_summary"] = analysis["summary"]
    return report
