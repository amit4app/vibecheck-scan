"""Command line entry point."""

from __future__ import annotations

import argparse
import os
import sys
import textwrap
from collections.abc import Sequence
from pathlib import Path

from vibecheck_scan import __version__
from vibecheck_scan.findings import Severity
from vibecheck_scan.integrations.hook import run_hook
from vibecheck_scan.integrations.mcp import serve
from vibecheck_scan.output import render_json, render_sarif, render_text
from vibecheck_scan.rules import ALL_RULES
from vibecheck_scan.scanner import ScanError, scan_path

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vibecheck-scan",
        description="Find common security mistakes in fast-built web apps.",
    )
    parser.add_argument("--version", action="version", version=f"vibecheck-scan {__version__}")
    commands = parser.add_subparsers(dest="command", metavar="COMMAND")

    scan = commands.add_parser("scan", help="scan a folder or file")
    scan.add_argument("path", nargs="?", default=".", help="folder or file to scan (default: .)")
    scan.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--output", "-o", help="write the report to this file")
    scan.add_argument(
        "--fail-on",
        choices=["low", "medium", "high", "critical", "none"],
        default="low",
        help="exit with 1 when a finding is at least this severe (default: low)",
    )
    scan.add_argument("--no-git", action="store_true", help="don't ask git which files it tracks")
    scan.add_argument("--no-color", action="store_true", help="plain text output")

    commands.add_parser("rules", help="list the rules")
    hook = commands.add_parser("hook", help="run as a coding assistant hook (reads JSON on stdin)")
    hook.add_argument(
        "--min-severity", choices=["low", "medium", "high", "critical"], default="medium"
    )
    commands.add_parser("mcp", help="run as an MCP server over stdio")
    return parser


def _use_color(args: argparse.Namespace) -> bool:
    return (
        not args.no_color
        and args.output is None
        and "NO_COLOR" not in os.environ
        and sys.stdout.isatty()
    )


def _scan(args: argparse.Namespace) -> int:
    try:
        result = scan_path(Path(args.path), use_git=not args.no_git)
    except ScanError as error:
        print(f"vibecheck-scan: {error}", file=sys.stderr)
        return EXIT_ERROR

    if args.format == "json":
        report = render_json(result)
    elif args.format == "sarif":
        report = render_sarif(result)
    else:
        report = render_text(result, color=_use_color(args))

    if args.output:
        Path(args.output).write_text(report, encoding="utf-8")
    else:
        sys.stdout.write(report)

    if args.fail_on == "none":
        return EXIT_CLEAN
    threshold = Severity.parse(args.fail_on)
    return EXIT_FINDINGS if any(f.severity >= threshold for f in result.findings) else EXIT_CLEAN


def _rules() -> int:
    for rule in ALL_RULES:
        print(f"{rule.id}  {rule.severity.label:<8}  {rule.title}")
        print(textwrap.fill(rule.why, width=88, initial_indent="    ", subsequent_indent="    "))
        print()
    return EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    if args.command == "rules":
        return _rules()
    if args.command == "hook":
        return run_hook(sys.stdin.read(), Severity.parse(args.min_severity))
    if args.command == "mcp":
        return serve(sys.stdin, sys.stdout)
    _parser().print_help()
    return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
