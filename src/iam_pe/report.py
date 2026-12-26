"""Render analysis results as text, JSON, or Mermaid."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping, Sequence

from . import __version__
from .graph import Path, Step, UnconfirmedEdge

REPORT_SCHEMA = "iam-pe.report/v1"

# Every analyze report carries these notices. They are deliberately explicit so
# a confirmed path is never misread as proof that no unmodeled control blocks it.
ANALYSIS_NOTICES: tuple[str, ...] = (
    "Service control policies (SCPs) are not evaluated; organization-level policies may block or alter the modeled permissions.",
    "Session policies are not evaluated; permissions of assumed-role sessions may be narrower than the modeled principal policies.",
    "Resource-based policies are not evaluated except the existing trust-policy handling for sts:AssumeRole; resource policies may allow or block access outside this model.",
    "Permission boundaries are only partially evaluated: the evaluator models boundary allow/deny filtering for modeled identity-policy requests, but not every AWS boundary interaction with other controls.",
    "Confirmed paths may still be blocked by unseen controls that iam-pe does not evaluate, including SCPs, session policies, non-trust resource-based policies, and incomplete permission-boundary interactions.",
)


def stable_finding_id(
    rule_id: str,
    source: str,
    target: str,
    steps: Sequence[Step | Mapping[str, Any]],
) -> str:
    """Return a deterministic ID for a path independent of report ordering.

    The hash covers the rule, source, target, and ordered ``(action, resource)``
    step sequence. Decisions, evidence, descriptions, and index-based IDs are
    intentionally excluded so an unconfirmed path that becomes confirmed keeps
    the same stable ID.
    """

    canonical_steps: list[dict[str, str]] = []
    for step in steps:
        if isinstance(step, Mapping):
            action = step["action"]
            resource = step["resource"]
        else:
            action = step.action
            resource = step.resource
        canonical_steps.append(
            {"action": str(action).lower(), "resource": str(resource)}
        )
    payload = {
        "rule_id": rule_id,
        "source": source,
        "target": target,
        "steps": canonical_steps,
    }
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _step_to_dict(step: Step) -> dict[str, Any]:
    return {
        "action": step.action,
        "resource": step.resource,
        "decision": step.decision.effect.value,
        "reason": step.decision.reason,
        "description": step.description,
        "evidence": [
            {
                "policy": evidence.policy,
                "effect": evidence.effect,
                "sid": evidence.sid,
                "statement_index": evidence.statement_index,
                "detail": evidence.detail,
            }
            for evidence in step.decision.evidence
        ],
    }


def build_report(
    scenario: str,
    paths: Sequence[Path],
    unconfirmed: Sequence[UnconfirmedEdge] = (),
    *,
    context: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for index, path in enumerate(paths, start=1):
        first_edge = path.edges[0]
        steps = [step for edge in path.edges for step in edge.steps]
        findings.append(
            {
                "id": f"F-{index:03d}",
                "stable_id": stable_finding_id(
                    first_edge.rule_id, path.source, path.target, steps
                ),
                "rule": first_edge.rule_id,
                "severity": first_edge.severity,
                "title": first_edge.title,
                "source": path.source,
                "target": path.target,
                "path": [path.source, *(edge.dst for edge in path.edges)],
                "edges": [{"src": edge.src, "dst": edge.dst, "rule": edge.rule_id} for edge in path.edges],
                "steps": [_step_to_dict(step) for step in steps],
                "remediation": first_edge.remediation,
            }
        )

    unconfirmed_items: list[dict[str, Any]] = []
    for index, edge in enumerate(unconfirmed, start=1):
        unconfirmed_items.append(
            {
                "id": f"U-{index:03d}",
                "stable_id": stable_finding_id(
                    edge.rule_id, edge.src, edge.dst, edge.steps
                ),
                "rule": edge.rule_id,
                "source": edge.src,
                "target": edge.dst,
                "steps": [_step_to_dict(step) for step in edge.steps],
            }
        )

    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA,
        "tool": "iam-pe",
        "tool_version": __version__,
        "scenario": scenario,
        "notices": list(ANALYSIS_NOTICES),
        "findings": findings,
        "unconfirmed": unconfirmed_items,
        "summary": {"findings": len(findings), "unconfirmed": len(unconfirmed_items)},
    }
    if context:
        report["context"] = {str(key): value for key, value in sorted(context.items())}
    return report


def _format_step(number: int, step: dict[str, Any]) -> list[str]:
    lines = [f"    {number}. {step['action']} on {step['resource']}  [{step['decision']}]"]
    if step["description"]:
        lines.append(f"       what: {step['description']}")
    for evidence in step["evidence"]:
        sid = f", sid={evidence['sid']}" if evidence["sid"] else ""
        detail = f" -- {evidence['detail']}" if evidence["detail"] else ""
        lines.append(f"       evidence: {evidence['policy']} ({evidence['effect']}{sid}){detail}")
    if not step["evidence"]:
        lines.append(f"       reason: {step['reason']}")
    return lines


def render_text(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"Scenario: {report['scenario']}",
        f"Findings: {summary['findings']} confirmed, {summary['unconfirmed']} unconfirmed",
        "",
        "Notices:",
    ]
    for notice in report.get("notices", ()):
        lines.append(f"  - {notice}")
    lines.append("")

    if not report["findings"] and not report["unconfirmed"]:
        lines.append("No confirmed privilege-escalation paths found.")
        return "\n".join(lines).rstrip() + "\n"

    for finding in report["findings"]:
        lines.append(f"[{finding['id']}] {finding['severity'].upper()}  {finding['rule']}")
        lines.append(f"  {finding['source']} -> {finding['target']}")
        if len(finding["path"]) > 2:
            lines.append(f"  path: {' -> '.join(finding['path'])}")
        for number, step in enumerate(finding["steps"], start=1):
            lines.extend(_format_step(number, step))
        lines.append(f"  remediation: {finding['remediation']}")
        lines.append("")

    for item in report["unconfirmed"]:
        lines.append(f"[{item['id']}] UNCONFIRMED  {item['rule']}")
        lines.append(f"  {item['source']} -> {item['target']}")
        for number, step in enumerate(item["steps"], start=1):
            lines.extend(_format_step(number, step))
        lines.append("  note: at least one step could not be confirmed; review the conditions manually.")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def _md_code(value: str) -> str:
    if "`" not in value:
        return f"`{value}`"
    return f"`` {value} ``"


def _markdown_steps(steps: Sequence[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for number, step in enumerate(steps, start=1):
        lines.append(
            f"{number}. **{_md_code(step['action'])}** on {_md_code(step['resource'])} — **{step['decision']}**"
        )
        if step["description"]:
            lines.append(f"    - what: {step['description']}")
        for evidence in step["evidence"]:
            sid = f", sid={evidence['sid']}" if evidence["sid"] else ""
            detail = f" — {evidence['detail']}" if evidence["detail"] else ""
            lines.append(
                f"    - evidence: {_md_code(evidence['policy'])} ({evidence['effect']}{sid}){detail}"
            )
        if not step["evidence"]:
            lines.append(f"    - reason: {step['reason']}")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"# iam-pe report: {report['scenario']}",
        "",
        f"- **Confirmed findings:** {summary['findings']}",
        f"- **Unconfirmed paths:** {summary['unconfirmed']}",
        "",
        "## Notices",
        "",
    ]
    for notice in report.get("notices", ()):
        lines.append(f"- {notice}")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No confirmed privilege-escalation paths found.")
    else:
        for finding in report["findings"]:
            lines.append(
                f"### [{finding['id']}] {finding['severity'].upper()} — {finding['rule']}"
            )
            lines.append("")
            lines.append(f"**{_md_code(finding['source'])} → {_md_code(finding['target'])}**")
            lines.append("")
            if len(finding["path"]) > 2:
                rendered_path = " → ".join(_md_code(node) for node in finding["path"])
                lines.append(f"- **Path:** {rendered_path}")
            lines.append(f"- **Remediation:** {finding['remediation']}")
            lines.extend(["", "#### Steps", ""])
            lines.extend(_markdown_steps(finding["steps"]))
            lines.append("")

    if report["unconfirmed"]:
        lines.extend(["", "## Unconfirmed paths", ""])
        for item in report["unconfirmed"]:
            lines.append(f"### [{item['id']}] UNCONFIRMED — {item['rule']}")
            lines.append("")
            lines.append(f"**{_md_code(item['source'])} → {_md_code(item['target'])}**")
            lines.extend(["", "#### Steps", ""])
            lines.extend(_markdown_steps(item["steps"]))
            lines.append("")
            lines.append(
                "- **Note:** at least one step could not be confirmed; review the conditions manually."
            )
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _mermaid_id(name: str) -> str:
    return "n_" + re.sub(r"[^A-Za-z0-9_]", "_", name)


def render_mermaid(report: dict[str, Any]) -> str:
    lines = ["flowchart LR"]
    declared: set[str] = set()

    def node(name: str) -> str:
        node_id = _mermaid_id(name)
        if node_id not in declared:
            declared.add(node_id)
            lines.append(f'  {node_id}["{name}"]')
        return node_id

    for finding in report["findings"]:
        for edge in finding["edges"]:
            lines.append(f"  {node(edge['src'])} -->|{edge['rule']}| {node(edge['dst'])}")

    for item in report["unconfirmed"]:
        nodes = [item["source"], item["target"]]
        for src, dst in zip(nodes, nodes[1:]):
            lines.append(f'  {node(src)} -.->|"{item["rule"]} (unconfirmed)"| {node(dst)}')

    if len(lines) == 1:
        lines.append("  empty[No confirmed escalation paths]")
    return "\n".join(lines) + "\n"
