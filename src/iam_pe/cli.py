"""Command-line interface for iam-pe."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from .analyzer import analyze_account
from .aws_import import AuthorizationDetailsError, convert_authorization_details
from .context import ContextError, build_context
from .diff import (
    build_diff,
    diff_has_new_confirmed,
    load_diff_input,
    render_diff_json,
    render_diff_markdown,
    render_diff_text,
)
from .loader import SnapshotError, load_snapshot
from .report import render_json, render_markdown, render_mermaid, render_text
from .rules import RULES
from .sanitize import SanitizeError, sanitize_document
from .trust import analyze_trust, render_trust_json, render_trust_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iam-pe",
        description="Offline AWS IAM privilege-escalation path analyzer",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="analyze an offline account snapshot")
    analyze.add_argument("scenario", help="path to a snapshot JSON file (schema iam-pe.snapshot/v1)")
    analyze.add_argument(
        "--format", choices=("text", "json", "mermaid", "markdown"), default="text"
    )
    analyze.add_argument("--max-paths", type=int, default=50)
    analyze.add_argument(
        "--context",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help=(
            "condition key value for request context; repeat for multiple keys or "
            "multi-valued keys"
        ),
    )
    analyze.add_argument(
        "--context-file",
        metavar="PATH",
        help="JSON object mapping condition keys to scalar values or arrays of values",
    )
    analyze.add_argument(
        "--fail-on-finding",
        action="store_true",
        help="exit with code 2 when confirmed findings exist",
    )
    analyze.add_argument(
        "--chokepoints",
        action="store_true",
        help=(
            "add a ranked list of enablers (policy/trust statements and boundaries) "
            "whose removal would hit every reported path"
        ),
    )
    analyze.add_argument(
        "--include-unconfirmed",
        action="store_true",
        help=(
            "include unconfirmed paths in chokepoint analysis (only meaningful "
            "with --chokepoints)"
        ),
    )

    trust = subparsers.add_parser(
        "trust", help="classify role trust policies by external exposure"
    )
    trust.add_argument("scenario", help="path to a snapshot JSON file (schema iam-pe.snapshot/v1)")
    trust.add_argument("--format", choices=("text", "json"), default="text")
    trust.add_argument(
        "--fail-on-external",
        action="store_true",
        help="exit with code 2 when any role has external exposure (public, cross-account or guarded)",
    )

    importer = subparsers.add_parser(
        "import",
        aliases=["convert"],
        help="convert AWS get-account-authorization-details JSON into a snapshot",
    )
    importer.add_argument(
        "export", help="path to the JSON output of aws iam get-account-authorization-details"
    )
    importer.add_argument(
        "-o", "--output", metavar="PATH", help="write the snapshot to PATH (default: stdout)"
    )
    importer.add_argument("--name", help="snapshot name (default: input file stem)")
    importer.add_argument("--account-id", help="12-digit AWS account ID (default: from ARNs)")
    importer.add_argument(
        "--region", default="us-east-1", help="region for region-scoped ARNs (default: us-east-1)"
    )

    differ = subparsers.add_parser(
        "diff",
        help="compare findings between two snapshots or AWS exports",
    )
    differ.add_argument("before", help="before snapshot or AWS export JSON")
    differ.add_argument("after", help="after snapshot or AWS export JSON")
    differ.add_argument(
        "--format", choices=("text", "json", "markdown"), default="text"
    )
    differ.add_argument("--max-paths", type=int, default=50)
    differ.add_argument(
        "--context",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help=(
            "condition key value for request context; repeat for multiple keys or "
            "multi-valued keys"
        ),
    )
    differ.add_argument(
        "--context-file",
        metavar="PATH",
        help="JSON object mapping condition keys to scalar values or arrays of values",
    )
    differ.add_argument(
        "--fail-on-new",
        action="store_true",
        help=(
            "exit with code 2 when a new confirmed path appears or an existing "
            "path changes to confirmed"
        ),
    )
    differ.add_argument(
        "--account-id",
        help="12-digit AWS account ID for AWS export inputs (default: from ARNs)",
    )
    differ.add_argument(
        "--region",
        default="us-east-1",
        help="region for region-scoped ARNs in AWS export inputs (default: us-east-1)",
    )

    sanitizer = subparsers.add_parser(
        "sanitize",
        help="deterministically pseudonymize identifiers in a snapshot or AWS export",
    )
    sanitizer.add_argument(
        "input",
        help="snapshot or AWS get-account-authorization-details JSON (object or list of pages)",
    )
    sanitizer.add_argument(
        "-o", "--output", metavar="PATH", help="write sanitized JSON to PATH (default: stdout)"
    )
    sanitizer.add_argument(
        "--map-file",
        metavar="PATH",
        help="write the local original-to-pseudonym mapping JSON (never commit this file)",
    )

    subparsers.add_parser("list-rules", help="list implemented escalation rules")
    return parser


def _cmd_analyze(args: argparse.Namespace) -> int:
    try:
        context = build_context(args.context, args.context_file)
        account = load_snapshot(args.scenario)
    except (OSError, SnapshotError, ContextError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = analyze_account(
        account,
        max_paths=args.max_paths,
        context=context or None,
        chokepoints=args.chokepoints,
        include_unconfirmed=args.include_unconfirmed,
    )
    renderers = {
        "text": render_text,
        "json": render_json,
        "mermaid": render_mermaid,
        "markdown": render_markdown,
    }
    sys.stdout.write(renderers[args.format](report))

    if args.fail_on_finding and report["summary"]["findings"] > 0:
        return 2
    return 0


def _cmd_trust(args: argparse.Namespace) -> int:
    try:
        account = load_snapshot(args.scenario)
    except (OSError, SnapshotError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = analyze_trust(account)
    renderers = {"text": render_trust_text, "json": render_trust_json}
    sys.stdout.write(renderers[args.format](report))

    if args.fail_on_external and report["summary"]["external"] > 0:
        return 2
    return 0


def _cmd_import(args: argparse.Namespace) -> int:
    try:
        data = json.loads(Path(args.export).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"error: {args.export}: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"error: {args.export}: invalid JSON: {exc}", file=sys.stderr)
        return 1

    name = args.name or Path(args.export).stem
    try:
        snapshot, warnings = convert_authorization_details(
            data,
            name=name,
            region=args.region,
            account_id=args.account_id,
        )
    except AuthorizationDetailsError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    rendered = json.dumps(snapshot, indent=2) + "\n"
    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(rendered)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    try:
        context = build_context(args.context, args.context_file)
        before_account, before_warnings = load_diff_input(
            args.before, account_id=args.account_id, region=args.region
        )
        after_account, after_warnings = load_diff_input(
            args.after, account_id=args.account_id, region=args.region
        )
    except (OSError, SnapshotError, AuthorizationDetailsError, ContextError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    for warning in (*before_warnings, *after_warnings):
        print(f"warning: {warning}", file=sys.stderr)

    before_report = analyze_account(
        before_account, max_paths=args.max_paths, context=context or None
    )
    after_report = analyze_account(
        after_account, max_paths=args.max_paths, context=context or None
    )
    diff_report = build_diff(before_report, after_report)
    renderers = {
        "text": render_diff_text,
        "json": render_diff_json,
        "markdown": render_diff_markdown,
    }
    sys.stdout.write(renderers[args.format](diff_report))

    if args.fail_on_new and diff_has_new_confirmed(diff_report):
        return 2
    return 0


def _cmd_sanitize(args: argparse.Namespace) -> int:
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"error: {args.input}: {exc}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as exc:
        print(f"error: {args.input}: invalid JSON: {exc}", file=sys.stderr)
        return 1

    try:
        sanitized, mapping = sanitize_document(data)
    except SanitizeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    rendered = json.dumps(sanitized, indent=2) + "\n"
    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: {args.output}: {exc}", file=sys.stderr)
            return 1
    else:
        sys.stdout.write(rendered)

    if args.map_file:
        try:
            Path(args.map_file).write_text(
                json.dumps(mapping, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            print(f"error: {args.map_file}: {exc}", file=sys.stderr)
            return 1
        print(
            "warning: mapping file contains original identifiers; keep it local and never commit it",
            file=sys.stderr,
        )
    return 0


def _cmd_list_rules() -> int:
    for rule in RULES:
        print(f"{rule.id}  [{rule.severity}]  {rule.title}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "analyze":
        return _cmd_analyze(args)
    if args.command == "trust":
        return _cmd_trust(args)
    if args.command in ("import", "convert"):
        return _cmd_import(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "sanitize":
        return _cmd_sanitize(args)
    if args.command == "list-rules":
        return _cmd_list_rules()
    parser.error(f"unknown command: {args.command}")
    return 2
