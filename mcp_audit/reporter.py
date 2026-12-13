"""CLI (Rich), JSON, and Markdown report generators."""

from __future__ import annotations

import json
from io import StringIO

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from mcp_audit.models import AuditReport, Severity

_SEVERITY_STYLES: dict[str, str] = {
    Severity.CRITICAL.value: "bold red",
    Severity.HIGH.value: "bold orange1",
    Severity.MEDIUM.value: "bold yellow",
    Severity.LOW.value: "bold cyan",
}

_GRADE_STYLES: dict[str, str] = {
    "A+": "bold bright_green",
    "A": "bold green",
    "B": "bold cyan",
    "C": "bold yellow",
    "D": "bold orange1",
    "F": "bold red",
}


def render_cli_report(report: AuditReport, console: Console | None = None) -> None:
    """Print a colorized security scorecard and detailed remediation table using Rich."""
    out = console or Console()
    grade_style = _GRADE_STYLES.get(report.grade, "bold white")
    counts = report.severity_counts

    header_text = Text()
    header_text.append("mcp-audit ", style="bold bright_cyan")
    header_text.append("AI Agent & MCP Security Scorecard\n\n", style="bold white")
    header_text.append("Target:         ", style="dim")
    header_text.append(f"{report.target}\n", style="bold white")
    header_text.append("Security Grade: ", style="dim")
    header_text.append(f" {report.grade} ", style=f"{grade_style} reverse")
    header_text.append(f"   Score: {report.score}/100\n", style=grade_style)
    header_text.append("Files Scanned:  ", style="dim")
    header_text.append(f"{report.files_scanned}   ", style="white")
    header_text.append("Duration: ", style="dim")
    header_text.append(f"{report.scan_duration_ms:.2f} ms\n", style="white")
    header_text.append("Findings:       ", style="dim")
    header_text.append(f"CRITICAL={counts['CRITICAL']}  ", style="bold red")
    header_text.append(f"HIGH={counts['HIGH']}  ", style="bold orange1")
    header_text.append(f"MEDIUM={counts['MEDIUM']}  ", style="bold yellow")
    header_text.append(f"LOW={counts['LOW']}", style="bold cyan")

    border_color = "bright_green" if report.grade in {"A+", "A"} else "bright_cyan" if report.grade == "B" else "yellow" if report.grade == "C" else "red"
    out.print(Panel(header_text, border_style=border_color, box=box.ROUNDED, padding=(1, 2)))

    if not report.findings:
        out.print(
            Panel(
                "[bold bright_green]PASS[/bold bright_green]  No security vulnerabilities detected across prompt injection, command execution, path traversal, or secret exposure checks.",
                border_style="green",
                box=box.ROUNDED,
            )
        )
        return

    table = Table(
        title="Detected Vulnerabilities",
        box=box.SIMPLE_HEAVY,
        header_style="bold bright_cyan",
        show_lines=True,
    )
    table.add_column("Rule ID", style="bold white", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category", style="cyan")
    table.add_column("Location", style="magenta")
    table.add_column("Issue & Fix Summary")

    for finding in report.findings:
        sev = finding.severity_label
        sev_style = _SEVERITY_STYLES.get(sev, "white")
        loc = f"{finding.file_path}:{finding.line_number}"
        summary = (
            f"[bold white]{finding.title}[/bold white]\n"
            f"[dim]Code:[/dim] [yellow]{finding.code_snippet}[/yellow]\n"
            f"[dim]Why:[/dim]  {finding.explanation}"
        )
        table.add_row(
            finding.rule_id,
            f"[{sev_style}]{sev}[/{sev_style}]",
            finding.category,
            loc,
            summary,
        )

    out.print(table)


def format_cli_report_text(report: AuditReport, width: int = 100) -> str:
    """Render the Rich report to plain text (useful for file export or assertions)."""
    buf = StringIO()
    temp_console = Console(file=buf, force_terminal=False, color_system=None, width=width)
    render_cli_report(report, console=temp_console)
    return buf.getvalue()


def to_json(report: AuditReport, indent: int = 2) -> str:
    """Export AuditReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=indent, ensure_ascii=False)


def to_markdown(report: AuditReport) -> str:
    """Export AuditReport as a structured Markdown security audit report."""
    counts = report.severity_counts
    lines: list[str] = [
        "# mcp-audit Security Report",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Target** | `{report.target}` |",
        f"| **Security Grade** | **{report.grade}** ({report.score}/100) |",
        f"| **Files Scanned** | {report.files_scanned} |",
        f"| **Scan Duration** | {report.scan_duration_ms:.2f} ms |",
        (
            f"| **Severity Breakdown** | CRITICAL: {counts['CRITICAL']} | "
            f"HIGH: {counts['HIGH']} | MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']} |"
        ),
        "",
    ]

    if not report.findings:
        lines.extend(
            [
                "## Result",
                "",
                "No vulnerabilities were detected across prompt injection, command execution, path traversal, or secret exposure checks.",
                "",
            ]
        )
        return "\n".join(lines)

    lines.extend(["## Detailed Findings", ""])
    for idx, finding in enumerate(report.findings, start=1):
        lines.extend(
            [
                f"### {idx}. [{finding.severity_label}] {finding.title} (`{finding.rule_id}`)",
                "",
                f"- **Category:** {finding.category}",
                f"- **Location:** `{finding.file_path}:{finding.line_number}`",
                f"- **Detected Code:** `{finding.code_snippet}`",
                "",
                finding.explanation,
                "",
                "**Vulnerable Pattern:**",
                "```python",
                finding.vulnerable_example,
                "```",
                "",
                "**Recommended Fix:**",
                "```python",
                finding.fixed_example,
                "```",
                "",
            ]
        )

    return "\n".join(lines)
