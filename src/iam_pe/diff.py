"""Compare two snapshots or AWS exports by stable finding IDs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from . import __version__
from .aws_import import convert_authorization_details
from .loader import SNAPSHOT_SCHEMA, SnapshotError, parse_snapshot
from .models import Account
from .report import ANALYSIS_NOTICES, _md_code, render_json

DIFF_SCHEMA = "iam-pe.diff.report/v1"


def load_diff_input(
    path: str | Path,
    *,
    account_id: str | None = None,
    region: str = "us-east-1",
) -> tuple[Account, list[str]]:
    """Load a snapshot or an AWS authorization-details export.

    Returns ``(account, warnings)``. Snapshot detection is by the
    ``iam-pe.snapshot/v1`` schema marker; any other JSON object or list is
    passed to the offline AWS export importer.
    """

    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"{path}: invalid JSON: {exc}") from exc

    if isinstance(data, dict) and (
        data.get("schema") == SNAPSHOT_SCHEMA or "schema" in data
    ):
        return parse_snapshot(data, source=str(path)), []

    snapshot, warnings = convert_authorization_details(
        data,
        name=path.stem,
        region=region,
        account_id=account_id,
    )
    return parse_snapshot(snapshot, source=str(path)), warnings


def _normalize_entry(item: Mapping[str, Any], status: str) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "stable_id": item["stable_id"],
        "status": status,
        "rule": item["rule"],
        "source": item["source"],
        "target": item["target"],
        "steps": item["steps"],
    }
    for key in ("severity", "title", "path", "edges", "remediation"):
        if key in item:
            entry[key] = item[key]
    return entry


def _sort_key(entry: Mapping[str, Any]) -> tuple[str, str, str, str]:
    return (
        str(entry["rule"]),
        str(entry["source"]),
        str(entry["target"]),
        str(entry["stable_id"]),
    )


def _report_entries(report: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for item in report.get("findings", ()):
        normalized = _normalize_entry(item, "confirmed")
        entries[normalized["stable_id"]] = normalized
    for item in report.get("unconfirmed", ()):
        normalized = _normalize_entry(item, "unconfirmed")
        entries[normalized["stable_id"]] = normalized
    return entries


def build_diff(
    before_report: Mapping[str, Any],
    after_report: Mapping[str, Any],
) -> dict[str, Any]:
    """Build a deterministic diff report from two analyze reports."""

    before = _report_entries(before_report)
    after = _report_entries(after_report)

    new = sorted(
        (entry for stable_id, entry in after.items() if stable_id not in before),
        key=_sort_key,
    )
    resolved = sorted(
        (entry for stable_id, entry in before.items() if stable_id not in after),
        key=_sort_key,
    )

    changed: list[dict[str, Any]] = []
    unchanged = 0
    for stable_id in sorted(before.keys() & after.keys()):
        old = before[stable_id]
        new_entry = after[stable_id]
        if old["status"] == new_entry["status"]:
            unchanged += 1
            continue
        changed.append(
            {
                "stable_id": stable_id,
                "rule": new_entry["rule"],
                "source": new_entry["source"],
                "target": new_entry["target"],
                "change": f"{old['status']}->{new_entry['status']}",
                "before_status": old["status"],
                "after_status": new_entry["status"],
                "before": old,
                "after": new_entry,
            }
        )

    summary = {
        "new": len(new),
        "new_confirmed": sum(1 for entry in new if entry["status"] == "confirmed"),
        "new_unconfirmed": sum(1 for entry in new if entry["status"] == "unconfirmed"),
        "resolved": len(resolved),
        "resolved_confirmed": sum(
            1 for entry in resolved if entry["status"] == "confirmed"
        ),
        "resolved_unconfirmed": sum(
            1 for entry in resolved if entry["status"] == "unconfirmed"
        ),
        "changed": len(changed),
        "unchanged": unchanged,
        "before": {
            "findings": len(before_report.get("findings", ())),
            "unconfirmed": len(before_report.get("unconfirmed", ())),
        },
        "after": {
            "findings": len(after_report.get("findings", ())),
            "unconfirmed": len(after_report.get("unconfirmed", ())),
        },
    }
    return {
        "schema": DIFF_SCHEMA,
        "tool": "iam-pe",
        "tool_version": __version__,
        "before": {"scenario": before_report.get("scenario", "")},
        "after": {"scenario": after_report.get("scenario", "")},
        "notices": list(ANALYSIS_NOTICES),
        "summary": summary,
        "new": new,
        "resolved": resolved,
        "changed": changed,
        "unchanged_count": unchanged,
    }


def diff_has_new_confirmed(diff_report: Mapping[str, Any]) -> bool:
    """Return True when a new or newly confirmed path appears."""

    if any(entry.get("status") == "confirmed" for entry in diff_report.get("new", ())):
        return True
    return any(
        entry.get("after_status") == "confirmed"
        for entry in diff_report.get("changed", ())
    )


def _diff_step_lines(steps: Sequence[Mapping[str, Any]]) -> list[str]:
    lines: list[str] = []
    for number, step in enumerate(steps, start=1):
        lines.append(
            f"    {number}. {step['action']} on {step['resource']}  [{step['decision']}]"
        )
    return lines


def render_diff_text(report: Mapping[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"Diff: {report['before']['scenario']} -> {report['after']['scenario']}",
        f"New paths: {summary['new']} (confirmed={summary['new_confirmed']}, unconfirmed={summary['new_unconfirmed']})",
        f"Resolved paths: {summary['resolved']} (confirmed={summary['resolved_confirmed']}, unconfirmed={summary['resolved_unconfirmed']})",
        f"Changed statuses: {summary['changed']}",
        f"Unchanged: {summary['unchanged']}",
        "",
        "Notices:",
    ]
    for notice in report.get("notices", ()):
        lines.append(f"  - {notice}")
    lines.append("")

    for title, entries in (("NEW", report["new"]), ("RESOLVED", report["resolved"])):
        lines.append(f"{title}:")
        if not entries:
            lines.append("  (none)")
        for entry in entries:
            lines.append(
                f"  [{entry['status'].upper()}] {entry['stable_id']}  {entry['rule']}"
            )
            lines.append(f"    {entry['source']} -> {entry['target']}")
            lines.extend(_diff_step_lines(entry["steps"]))
        lines.append("")

    lines.append("CHANGED:")
    if not report["changed"]:
        lines.append("  (none)")
    for change in report["changed"]:
        lines.append(
            f"  {change['rule']}  {change['source']} -> {change['target']}  "
            f"({change['change']})  [{change['stable_id']}]"
        )
    return "\n".join(lines).rstrip() + "\n"


def render_diff_markdown(report: Mapping[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"# iam-pe diff: {report['before']['scenario']} → {report['after']['scenario']}",
        "",
        f"- **New paths:** {summary['new']} (confirmed={summary['new_confirmed']}, unconfirmed={summary['new_unconfirmed']})",
        f"- **Resolved paths:** {summary['resolved']} (confirmed={summary['resolved_confirmed']}, unconfirmed={summary['resolved_unconfirmed']})",
        f"- **Changed statuses:** {summary['changed']}",
        f"- **Unchanged:** {summary['unchanged']}",
        "",
        "## Notices",
        "",
    ]
    for notice in report.get("notices", ()):
        lines.append(f"- {notice}")
    lines.append("")

    for title, entries in (("NEW", report["new"]), ("RESOLVED", report["resolved"])):
        lines.extend([f"## {title}", ""])
        if not entries:
            lines.append("_None._")
            lines.append("")
            continue
        for entry in entries:
            lines.append(
                f"### [{entry['status'].upper()}] {entry['rule']} — {_md_code(entry['stable_id'])}"
            )
            lines.append("")
            lines.append(f"**{_md_code(entry['source'])} → {_md_code(entry['target'])}**")
            lines.append("")
            if entry.get("remediation"):
                lines.append(f"- **Remediation:** {entry['remediation']}")
            lines.append("")
            for number, step in enumerate(entry["steps"], start=1):
                lines.append(
                    f"{number}. **{_md_code(step['action'])}** on {_md_code(step['resource'])} — **{step['decision']}**"
                )
            lines.append("")

    lines.extend(["## CHANGED", ""])
    if not report["changed"]:
        lines.append("_None._")
    for change in report["changed"]:
        lines.append(
            f"- **{change['rule']}** {_md_code(change['source'])} → {_md_code(change['target'])}: "
            f"**{change['change']}** ({_md_code(change['stable_id'])})"
        )
    return "\n".join(lines).rstrip() + "\n"


def render_diff_json(report: Mapping[str, Any]) -> str:
    return render_json(dict(report))
