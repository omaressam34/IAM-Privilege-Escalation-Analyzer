"""Command-line interface for iam-pe."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from .analyzer import analyze_account
from .loader import SnapshotError, load_snapshot
from .report import render_json, render_mermaid, render_text
from .rules import RULES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iam-pe",
        description="Offline AWS IAM privilege-escalation path analyzer",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="analyze an offline account snapshot")
    analyze.add_argument("scenario", help="path to a snapshot JSON file (schema iam-pe.snapshot/v1)")
    analyze.add_argument("--format", choices=("text", "json", "mermaid"), default="text")
    analyze.add_argument("--max-paths", type=int, default=50)
    analyze.add_argument(
        "--fail-on-finding",
        action="store_true",
        help="exit with code 2 when confirmed findings exist",
    )

    subparsers.add_parser("list-rules", help="list implemented escalation rules")
    return parser


def _cmd_analyze(args: argparse.Namespace) -> int:
    try:
        account = load_snapshot(args.scenario)
    except (OSError, SnapshotError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    report = analyze_account(account, max_paths=args.max_paths)
    renderers = {"text": render_text, "json": render_json, "mermaid": render_mermaid}
    sys.stdout.write(renderers[args.format](report))

    if args.fail_on_finding and report["summary"]["findings"] > 0:
        return 2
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
    if args.command == "list-rules":
        return _cmd_list_rules()
    parser.error(f"unknown command: {args.command}")
    return 2
