"""Command-line interface for mcp-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from rich.console import Console

from mcp_audit.engine import scan_path
from mcp_audit.github_fetcher import GitHubFetchError, scan_github_url
from mcp_audit.models import AuditReport, Severity
from mcp_audit.pdf_report import generate_pdf_report
from mcp_audit.reporter import (
    format_cli_report_text,
    render_cli_report,
    to_json,
    to_markdown,
)


def _is_github_target(target: str) -> bool:
    lower = target.strip().lower()
    return lower.startswith(("https://github.com/", "http://github.com/", "https://www.github.com/"))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Zero-cost deterministic security scanner for AI Agents & MCP servers.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan a local file, directory, or public GitHub repository URL.",
    )
    scan_parser.add_argument(
        "target",
        help="Local file/directory path or https://github.com/<owner>/<repo> URL",
    )
    scan_parser.add_argument(
        "--format",
        choices=["cli", "json", "markdown", "pdf"],
        default="cli",
        help="Output report format (default: cli)",
    )
    scan_parser.add_argument(
        "--output",
        "-o",
        default=None,
        help="Optional output file path (defaults to mcp-audit-report.pdf when --format pdf)",
    )
    scan_parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit with code 1 if any finding meets or exceeds this severity threshold.",
    )
    scan_parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Include test, documentation, and example files when scanning directories.",
    )
    return parser


def _should_fail(report: AuditReport, fail_on: str | None) -> bool:
    if not fail_on:
        return False
    threshold = Severity(fail_on).rank
    return any(f.severity.rank <= threshold for f in report.findings)


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning POSIX exit code."""
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    err_console = Console(stderr=True)

    if args.command != "scan":
        parser.print_help()
        return 2

    try:
        if _is_github_target(args.target):
            report = scan_github_url(args.target, include_tests=args.include_tests)
        else:
            report = scan_path(args.target, include_tests=args.include_tests)
    except (FileNotFoundError, GitHubFetchError, ValueError) as exc:
        err_console.print(f"[bold red]Error:[/bold red] {exc}")
        return 1

    fmt = args.format
    if fmt == "cli":
        if args.output:
            text = format_cli_report_text(report)
            Path(args.output).write_text(text, encoding="utf-8")
            Console().print(f"[green]CLI report saved to[/green] {args.output}")
        else:
            render_cli_report(report)
    elif fmt == "json":
        payload = to_json(report)
        if args.output:
            Path(args.output).write_text(payload, encoding="utf-8")
            Console().print(f"[green]JSON report saved to[/green] {args.output}")
        else:
            sys.stdout.write(payload + "\n")
    elif fmt == "markdown":
        md = to_markdown(report)
        if args.output:
            Path(args.output).write_text(md, encoding="utf-8")
            Console().print(f"[green]Markdown report saved to[/green] {args.output}")
        else:
            sys.stdout.write(md + "\n")
    elif fmt == "pdf":
        out_file = Path(args.output or "mcp-audit-report.pdf")
        generate_pdf_report(report, output_path=out_file)
        Console().print(
            f"[bold bright_green]PDF Executive Report generated:[/bold bright_green] {out_file} "
            f"(Grade {report.grade}, {report.score}/100)"
        )

    return 1 if _should_fail(report, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
