"""Human-readable terminal output: a summary banner, a findings table and a verdict."""

from __future__ import annotations

import os
import sys
from typing import TextIO

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from mcp_guard.detectors import rule_coverage
from mcp_guard.models import FailOn, Rule, ScanReport, Severity

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}
_WIDE_TERMINAL = 160
"""Table width when stdout is not a terminal and ``COLUMNS`` is unset (CI logs)."""


def new_console(file: TextIO | None = None) -> Console:
    """Console for ``file`` (stdout by default).

    It uses the terminal width when writing to a terminal and a wide fixed width
    otherwise (piped output, CI logs, report files).
    """
    stream = sys.stdout if file is None else file
    if stream.isatty() or "COLUMNS" in os.environ:
        return Console(file=file)
    return Console(file=file, width=_WIDE_TERMINAL)


def summary_line(report: ScanReport) -> Text:
    """One line: files scanned and findings per severity."""
    counts = report.counts()
    summary = Text()
    summary.append(f"{report.files_scanned} file(s) scanned, {len(report.findings)} finding(s)")
    if report.findings:
        summary.append(": ")
        for index, severity in enumerate(Severity):
            if index:
                summary.append(", ")
            summary.append(f"{counts[severity]} {severity.value}", style=SEVERITY_STYLE[severity])
    summary.append(".")
    return summary


def render_terminal_report(report: ScanReport, console: Console) -> None:
    """Print the summary banner, the findings table, warnings and the pass/fail verdict."""
    counts = report.counts()
    exit_code = report.exit_code()
    border = "green" if exit_code == 0 else "red"

    banner = Text()
    banner.append(f"{report.files_scanned}", style="bold")
    banner.append(" file(s) scanned   ")
    for severity in Severity:
        banner.append(f"{counts[severity]} {severity.value}", style=SEVERITY_STYLE[severity])
        banner.append("   " if severity is not Severity.LOW else "")
    console.print(
        Panel(banner, title="[bold]mcp-guard[/]", subtitle=report.target, border_style=border)
    )

    if report.findings:
        console.print(_findings_table(report))
    else:
        console.print("No findings.", style="green")

    for warning in report.warnings:
        console.print(f"warning: {warning}", style="yellow")

    verdict = Text()
    if exit_code:
        failing = sum(
            counts[severity]
            for severity in Severity
            if severity.rank >= report.fail_on.rank
        )
        verdict.append("FAIL", style="bold red")
        verdict.append(
            f"  {failing} finding(s) at or above {report.fail_on.value} (exit code 1)"
        )
    else:
        verdict.append("PASS", style="bold green")
        verdict.append(f"  no findings at or above {report.fail_on.value} (exit code 0)")
    console.print(verdict)


def render_terminal_rules(rules: list[Rule], console: Console) -> None:
    """Print the rule catalog as a table."""
    table = Table(
        box=box.SIMPLE_HEAVY,
        header_style="bold",
        title=f"{len(rules)} built-in rule(s)",
        title_style="bold",
    )
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Category")
    table.add_column("Detects", overflow="fold")
    table.add_column("Scans", no_wrap=True)
    for rule in rules:
        table.add_row(
            rule.id,
            Text(rule.severity.value.upper(), style=SEVERITY_STYLE[rule.severity]),
            rule.category,
            rule.title,
            ", ".join(rule_coverage(rule.id)),
        )
    console.print(table)


def _findings_table(report: ScanReport) -> Table:
    table = Table(
        box=box.SIMPLE_HEAVY,
        header_style="bold",
        title=f"{len(report.findings)} finding(s)",
        title_style="bold",
    )
    table.add_column("File", overflow="fold", no_wrap=True, max_width=44)
    table.add_column("Line", justify="right", no_wrap=True)
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity", no_wrap=True)
    table.add_column("Message", overflow="fold", min_width=24)
    table.add_column("Remediation", overflow="fold", max_width=36, style="dim")
    for finding in report.findings:
        style = SEVERITY_STYLE[finding.severity]
        location = f"{finding.line}:{finding.col}" if finding.col else str(finding.line)
        table.add_row(
            finding.file,
            location,
            Text(finding.rule_id, style=style),
            Text(finding.severity.value.upper(), style=style),
            Text(finding.message),
            finding.remediation or "",
        )
    return table
