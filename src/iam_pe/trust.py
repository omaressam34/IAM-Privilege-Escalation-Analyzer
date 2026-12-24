"""Trust / external-exposure analysis for role trust policies.

For every role in a snapshot, classify who its trust policy allows to call
``sts:AssumeRole``:

- ``public`` — any AWS principal, with no condition that restricts an
  arbitrary caller (``Principal: "*"`` or ``{"AWS": "*"}``).
- ``cross_account_wildcard`` — principals in another account matched by a
  wildcard (e.g. ``StringLike`` on ``aws:PrincipalArn``, an account-field
  wildcard, or an organization-wide restriction).
- ``cross_account_specific`` — a named foreign account (root ARN or 12-digit
  account ID) or an exact foreign principal ARN.
- ``guarded`` — a nominal wildcard trust narrowed by a condition that does not
  pin a concrete principal or account (``aws:PrincipalOrgID``,
  ``aws:SourceArn`` / ``aws:SourceAccount`` / ``aws:SourceVpce``).
- ``unknown`` — depends on unsupported principals or conditions
  (``NotPrincipal``, ``Federated``, wildcards inside a principal ARN,
  unsupported condition keys/operators).
- ``same_account`` — only principals in the role's own account.
- ``none`` — no ``Allow sts:AssumeRole`` for IAM principals (e.g. a
  service-only or absent trust policy).

Conditions are inspected structurally: recognised guard keys narrow the scope
(``aws:PrincipalArn``, ``aws:PrincipalAccount``, ``aws:PrincipalOrgID``,
``aws:Source*``); non-narrowing guards (``sts:ExternalId``,
``aws:MultiFactorAuthPresent``, ``aws:SecureTransport``) are reported as
restrictions without changing the scope; any other key or operator makes the
statement ``unknown``.

Known limitation (documented in docs/design.md): ``Deny`` statements in trust
policies are not netted against exposure classes.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from . import __version__
from .evaluator import statement_action_matches
from .matching import arn_account
from .models import Account, Principal, Statement

TRUST_REPORT_SCHEMA = "iam-pe.trust.report/v1"

EXPOSURE_CLASSES = (
    "public",
    "cross_account_wildcard",
    "cross_account_specific",
    "guarded",
    "unknown",
    "same_account",
    "none",
)
EXTERNAL_EXPOSURES = frozenset(
    {"public", "cross_account_wildcard", "cross_account_specific", "guarded"}
)
# Headline priority: most severe first.
_PRIORITY = ("public", "cross_account_wildcard", "cross_account_specific", "guarded", "unknown", "same_account", "none")
# Most specific constraint wins when several narrowing conditions are AND-combined.
_CONSTRAINT_PRIORITY = ("same_account", "cross_account_specific", "cross_account_wildcard", "guarded", "public")

_SUPPORTED_OPERATORS_LOWER = frozenset(
    {"stringequals", "stringnotequals", "stringlike", "stringnotlike", "arnequals", "arnlike", "bool", "null"}
)
_MATCHING_OPERATORS_LOWER = frozenset({"stringequals", "arnequals", "stringlike", "arnlike"})
_NARROWING_KEYS = frozenset(
    {"aws:principalarn", "aws:principalaccount", "aws:principalorgid", "aws:sourcearn", "aws:sourceaccount", "aws:sourcevpce"}
)
_ADVISORY_ONLY_KEYS = frozenset({"sts:externalid", "aws:multifactorauthpresent", "aws:securetransport"})
_SOURCE_KEYS = frozenset({"aws:sourcearn", "aws:sourceaccount", "aws:sourcevpce"})
_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")


@dataclass(frozen=True)
class StatementAssessment:
    statement_index: int
    sid: str | None
    exposure: str  # EXPOSURE_CLASSES or "service"
    reasons: tuple[str, ...]
    restrictions: tuple[str, ...]
    advisories: tuple[str, ...]
    services: tuple[str, ...] = ()


@dataclass(frozen=True)
class RoleTrustFinding:
    role: str
    exposure: str
    restrictions: tuple[str, ...]
    advisories: tuple[str, ...]
    services: tuple[str, ...]
    statements: tuple[StatementAssessment, ...]


def _unique(items: Iterable[str]) -> tuple[str, ...]:
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return tuple(seen)


def _stringify(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _string_values(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(_stringify(v) for v in raw if isinstance(v, (str, int, float, bool)))
    if isinstance(raw, (str, int, float, bool)):
        return (_stringify(raw),)
    return ()


# ---------------------------------------------------------------------------
# Principal parsing


def _classify_aws_entry(entry: str, account_id: str) -> tuple[str, str | None, str]:
    """Return (kind, value, unknown_reason) for one entry of a trust AWS principal."""
    text = entry.strip()
    if text == "*":
        return ("any", None, "")
    if "*" in text or "?" in text:
        return ("unknown", None, f"wildcard inside a Principal ARN ({text!r}) is not valid IAM principal matching")
    if _ACCOUNT_ID_RE.fullmatch(text):
        return ("same_account" if text == account_id else "foreign_account", text, "")
    if not text.startswith("arn:aws:iam::"):
        return ("unknown", None, f"unrecognized AWS principal {text!r}")
    account = arn_account(text)
    if account is None or not _ACCOUNT_ID_RE.fullmatch(account):
        return ("unknown", None, f"unrecognized AWS principal {text!r}")
    resource = text.split(":", 5)[5] if len(text.split(":")) >= 6 else ""
    same = account == account_id
    if resource == "root":
        return ("same_account" if same else "foreign_account", account, "")
    if resource.startswith("user/") or resource.startswith("role/"):
        return ("same_principal" if same else "foreign_principal", text, "")
    return ("unknown", None, f"unrecognized AWS principal {text!r}")


# ---------------------------------------------------------------------------
# Condition scanning


def _scan_condition(
    condition: Mapping[str, Any] | None,
) -> tuple[list[tuple[str, str, tuple[str, ...]]], list[str], list[str]]:
    """Return (narrowing constraints, restriction labels, unknown reasons)."""
    constraints: list[tuple[str, str, tuple[str, ...]]] = []
    restrictions: list[str] = []
    unknowns: list[str] = []
    if not condition:
        return constraints, restrictions, unknowns
    if not isinstance(condition, Mapping):
        return constraints, restrictions, ["malformed Condition block"]

    for operator, block in condition.items():
        op = operator.lower()
        if op not in _SUPPORTED_OPERATORS_LOWER:
            unknowns.append(f"unsupported condition operator {operator}")
            continue
        if not isinstance(block, Mapping):
            unknowns.append(f"malformed condition block for {operator}")
            continue
        for key, raw in block.items():
            key_lower = key.lower()
            values = _string_values(raw)
            if not values:
                unknowns.append(f"malformed condition value for {key}")
                continue
            label = f"{key}={'|'.join(values)}"
            if key_lower in _NARROWING_KEYS:
                if op in _MATCHING_OPERATORS_LOWER:
                    constraints.append((operator, key, values))
                    restrictions.append(label)
                else:
                    unknowns.append(f"cannot classify condition {operator} on {key}")
            elif key_lower in _ADVISORY_ONLY_KEYS:
                restrictions.append(label)
            else:
                unknowns.append(f"unsupported condition key {key}")
    return constraints, restrictions, unknowns


def _scope_from_arn_pattern(pattern: str, account_id: str) -> tuple[str | None, str]:
    if "*" not in pattern and "?" not in pattern:
        account = arn_account(pattern) if pattern.startswith("arn:aws:iam::") else None
        if account is None:
            return None, f"unrecognized ARN pattern {pattern!r} for aws:PrincipalArn"
        return ("same_account" if account == account_id else "cross_account_specific"), ""
    if pattern == "*":
        return "public", ""
    if not pattern.startswith("arn:aws:iam::"):
        return "cross_account_wildcard", ""
    parts = pattern.split(":", 5)
    account_field = parts[4] if len(parts) > 4 else ""
    if "*" in account_field or "?" in account_field:
        return "cross_account_wildcard", ""
    if account_field == account_id:
        return "same_account", ""
    return "cross_account_wildcard", ""


def _scope_from_constraints(
    account_id: str,
    constraints: Iterable[tuple[str, str, tuple[str, ...]]],
) -> tuple[str | None, list[str]]:
    candidates: list[str] = []
    unknowns: list[str] = []
    for operator, key, values in constraints:
        key_lower = key.lower()
        op_lower = operator.lower()
        if key_lower == "aws:principalarn":
            if op_lower in ("stringequals", "arnequals"):
                for value in values:
                    if "*" in value or "?" in value:
                        unknowns.append(f"wildcard in {operator} value for {key} is not valid ARN matching")
                        continue
                    account = arn_account(value) if value.startswith("arn:aws:iam::") else None
                    if account is None:
                        unknowns.append(f"unrecognized ARN in {key}: {value!r}")
                        continue
                    candidates.append("same_account" if account == account_id else "cross_account_specific")
            else:  # StringLike / ArnLike
                for pattern in values:
                    scope, reason = _scope_from_arn_pattern(pattern, account_id)
                    if scope is None:
                        unknowns.append(reason)
                    else:
                        candidates.append(scope)
        elif key_lower == "aws:principalaccount":
            if op_lower == "stringequals":
                for value in values:
                    if _ACCOUNT_ID_RE.fullmatch(value):
                        candidates.append("same_account" if value == account_id else "cross_account_specific")
                    else:
                        unknowns.append(f"invalid account ID in {key}: {value!r}")
            else:  # StringLike
                for pattern in values:
                    if pattern == account_id:
                        candidates.append("same_account")
                    elif _ACCOUNT_ID_RE.fullmatch(pattern):
                        candidates.append("cross_account_specific")
                    elif "*" in pattern or "?" in pattern:
                        candidates.append("cross_account_wildcard")
                    else:
                        unknowns.append(f"invalid account ID pattern in {key}: {pattern!r}")
        elif key_lower == "aws:principalorgid" or key_lower in _SOURCE_KEYS:
            candidates.append("guarded")
    if unknowns:
        return None, unknowns
    if not candidates:
        return None, []
    return min(candidates, key=_CONSTRAINT_PRIORITY.index), []


# ---------------------------------------------------------------------------
# Statement / role assessment


def _effective_for_tag(
    kind: str,
    value: str | None,
    cond_scope: str | None,
    restrictions: tuple[str, ...],
) -> tuple[str, list[str]]:
    guards = f"; guards: {', '.join(restrictions)}" if restrictions else ""

    if kind == "any":
        exposure = cond_scope or "public"
        reason = "trust allows any AWS principal (Principal '*')"
        if cond_scope and cond_scope != "public":
            reason += f"; narrowed by condition to {cond_scope} ({', '.join(restrictions)})"
        elif cond_scope == "public":
            reason += "; condition does not restrict an arbitrary principal"
        elif restrictions:
            reason += f"; no identity-restricting condition{guards}"
        else:
            reason += " with no condition"
        return exposure, [reason]

    if kind == "foreign_account":
        base = f"trust allows any principal in foreign account {value}"
        if cond_scope == "same_account":
            return "same_account", [base + "; condition restricts assumption to the role's own account"]
        if cond_scope == "cross_account_wildcard":
            return "cross_account_wildcard", [base + "; condition matches principals with a wildcard pattern"]
        if cond_scope == "cross_account_specific":
            return "cross_account_specific", [base + "; condition restricts assumption to a specific principal"]
        return "cross_account_specific", [base + (guards or " with no condition")]

    if kind == "foreign_principal":
        base = f"trust allows foreign principal {value}"
        if cond_scope == "same_account":
            return "same_account", [base + "; condition restricts assumption to the role's own account"]
        if cond_scope == "cross_account_wildcard":
            return "cross_account_wildcard", [base + "; condition matches principals with a wildcard pattern"]
        return "cross_account_specific", [base + (guards or " with no condition")]

    # same_account / same_principal
    if kind == "same_account":
        base = "trust allows any principal in the role's own account"
    else:
        base = f"trust allows same-account principal {value}"
    if cond_scope in ("public", "cross_account_wildcard", "cross_account_specific"):
        return "unknown", [f"conflicting scopes: {base} with condition scope {cond_scope}"]
    return "same_account", [base + (guards or " with no condition")]


def _assess_statement(account_id: str, index: int, statement: Statement) -> StatementAssessment:
    if statement.not_principal is not None:
        return StatementAssessment(index, statement.sid, "unknown", ("NotPrincipal is not supported",), (), ())
    principal = statement.principal
    if principal is None:
        return StatementAssessment(index, statement.sid, "unknown", ("statement has no Principal",), (), ())

    tags: list[tuple[str, str | None]] = []
    services: list[str] = []
    unknown_reasons: list[str] = []

    if "*" in principal:
        tags.append(("any", None))
    for entry in principal.get("AWS", ()):
        kind, value, reason = _classify_aws_entry(entry, account_id)
        if kind == "unknown":
            unknown_reasons.append(reason)
        else:
            tags.append((kind, value))
    services.extend(principal.get("Service", ()))
    for key in principal:
        if key not in ("*", "AWS", "Service"):
            unknown_reasons.append(f"unsupported principal type {key!r}")

    constraints, restriction_list, condition_unknowns = _scan_condition(statement.condition)
    restrictions = tuple(restriction_list)
    unknown_reasons.extend(condition_unknowns)
    if unknown_reasons:
        return StatementAssessment(index, statement.sid, "unknown", tuple(unknown_reasons), restrictions, ())

    if not tags and services:
        has_source_guard = any(
            label.split("=", 1)[0].lower() in _SOURCE_KEYS for label in restrictions
        )
        advisories: tuple[str, ...] = () if has_source_guard else ("service_trust_without_source_conditions",)
        reason = f"trust allows AWS service principal(s): {', '.join(services)}"
        return StatementAssessment(
            index, statement.sid, "service", (reason,), restrictions, advisories, tuple(services)
        )

    if not tags:
        return StatementAssessment(
            index, statement.sid, "unknown", ("statement has no recognizable Principal",), restrictions, ()
        )

    cond_scope, scope_unknowns = _scope_from_constraints(account_id, constraints)
    if scope_unknowns:
        return StatementAssessment(index, statement.sid, "unknown", tuple(scope_unknowns), restrictions, ())

    advisories_list: list[str] = []
    if any(
        key.lower() == "aws:principalarn" and operator.lower() in ("stringlike", "arnlike")
        for operator, key, _ in constraints
    ):
        advisories_list.append("wildcard_principal_arn_condition")

    per_tag = [_effective_for_tag(kind, value, cond_scope, restrictions) for kind, value in tags]
    exposure = min((cls for cls, _ in per_tag), key=_PRIORITY.index)
    reasons: list[str] = []
    for _, tag_reasons in per_tag:
        reasons.extend(r for r in tag_reasons if r not in reasons)

    if exposure in ("cross_account_wildcard", "cross_account_specific") and not any(
        label.lower().startswith("sts:externalid=") for label in restrictions
    ):
        advisories_list.append("cross_account_without_external_id")

    return StatementAssessment(
        index, statement.sid, exposure, tuple(reasons), restrictions, tuple(sorted(advisories_list))
    )


def assess_role(account_id: str, role: Principal) -> RoleTrustFinding:
    """Classify the trust policy of one role."""
    assessments: list[StatementAssessment] = []
    trust = role.trust_policy
    if trust is not None:
        for index, statement in enumerate(trust.statements):
            if statement.effect != "Allow":
                continue  # Deny statements are not netted into exposure (documented limitation)
            if not statement_action_matches(statement, "sts:AssumeRole"):
                continue
            assessments.append(_assess_statement(account_id, index, statement))

    iam_classes = [a.exposure for a in assessments if a.exposure in _PRIORITY]
    exposure = min(iam_classes, key=_PRIORITY.index) if iam_classes else "none"
    restrictions = _unique(r for a in assessments for r in a.restrictions)
    advisories = tuple(sorted(_unique(x for a in assessments for x in a.advisories)))
    services = _unique(s for a in assessments for s in a.services)
    return RoleTrustFinding(role.id, exposure, restrictions, advisories, services, tuple(assessments))


# ---------------------------------------------------------------------------
# Report


def analyze_trust(account: Account) -> dict[str, Any]:
    """Build the trust-exposure report for every role in ``account``."""
    roles = sorted(
        (principal for principal in account.principals.values() if principal.kind == "role"),
        key=lambda principal: principal.id,
    )
    findings = [assess_role(account.account_id, role) for role in roles]
    findings.sort(key=lambda finding: (_PRIORITY.index(finding.exposure), finding.role))

    counts = {cls: 0 for cls in EXPOSURE_CLASSES}
    for finding in findings:
        counts[finding.exposure] += 1

    return {
        "schema": TRUST_REPORT_SCHEMA,
        "tool": "iam-pe",
        "tool_version": __version__,
        "scenario": account.name,
        "roles": [
            {
                "role": finding.role,
                "exposure": finding.exposure,
                "external": finding.exposure in EXTERNAL_EXPOSURES,
                "restrictions": list(finding.restrictions),
                "advisories": list(finding.advisories),
                "services": list(finding.services),
                "statements": [
                    {
                        "statement_index": statement.statement_index,
                        "sid": statement.sid,
                        "exposure": statement.exposure,
                        "reasons": list(statement.reasons),
                        "restrictions": list(statement.restrictions),
                        "advisories": list(statement.advisories),
                    }
                    for statement in finding.statements
                ],
            }
            for finding in findings
        ],
        "summary": {
            "roles": len(findings),
            "external": sum(counts[cls] for cls in EXTERNAL_EXPOSURES),
            **counts,
        },
    }


def render_trust_json(report: Mapping[str, Any]) -> str:
    return json.dumps(report, indent=2) + "\n"


def render_trust_text(report: Mapping[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"Scenario: {report['scenario']}",
        (
            f"Roles: {summary['roles']} total, {summary['external']} external "
            f"(public={summary['public']}, cross_account_wildcard={summary['cross_account_wildcard']}, "
            f"cross_account_specific={summary['cross_account_specific']}, guarded={summary['guarded']}; "
            f"unknown={summary['unknown']}, same_account={summary['same_account']}, none={summary['none']})"
        ),
        "",
    ]
    if not report["roles"]:
        lines.append("No roles in snapshot.")
        return "\n".join(lines) + "\n"

    for role in report["roles"]:
        lines.append(f"Role: {role['role']}")
        lines.append(f"  exposure: {role['exposure']}")
        if role["services"]:
            lines.append(f"  services: {', '.join(role['services'])}")
        for statement in role["statements"]:
            sid = f" sid={statement['sid']}" if statement["sid"] else ""
            lines.append(f"  statement[{statement['statement_index']}]{sid} -> {statement['exposure']}")
            for reason in statement["reasons"]:
                lines.append(f"    - {reason}")
        if role["restrictions"]:
            lines.append(f"  restrictions: {', '.join(role['restrictions'])}")
        if role["advisories"]:
            lines.append(f"  advisories: {', '.join(role['advisories'])}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
