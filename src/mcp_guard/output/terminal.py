"""Human-readable terminal output: a summary banner, a findings table and a verdict.

Column widths are worked out from the console width instead of being left to
Rich: Rich never shrinks a ``no_wrap`` column and crops whatever exceeds the
console, so a table that does not fit would silently lose text.
"""

from __future__ import annotations

import os
import sys
from typing import TextIO

from rich import box
from rich.console import Console
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from mcp_guard.detectors import rule_coverage
from mcp_guard.models import Rule, ScanReport, Severity
from mcp_guard.rules import RULES

SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}
WIDE_TERMINAL = 160
"""Table width when stdout is not a terminal and ``COLUMNS`` is unset (CI logs)."""

REMEDIATION_COLUMN_FROM = 100
"""From this console width on, the table has a Remediation column; below it the
fix for each rule is listed under the table."""

LIST_BELOW = 56
"""Below this console width there is no room for a table; findings are listed."""

COLUMN_SPACES = 3
"""Rich pads every column with one space on each side and puts one space between
columns, so ``n`` columns cost ``COLUMN_SPACES * n + 1`` characters: the margin
of the table adds one more."""

FILE_WIDTH = 40
"""Longest file path shown in one line of the table; longer paths wrap."""
RULE_WIDTH = len("MCP004")
SEVERITY_WIDTH = len("CRITICAL")
"""A severity is never wider than its longest name, ``CRITICAL``."""


def new_console(file: TextIO | None = None) -> Console:
    """Console for ``file`` (stdout by default).

    It uses the terminal width when writing to a terminal and a wide fixed width
    otherwise (piped output, CI logs, report files). ``COLUMNS`` overrides both
    when it holds a positive number. The width is always passed explicitly, so a
    stray ``COLUMNS=0`` cannot leave it undefined.
    """
    stream = sys.stdout if file is None else file
    columns = _columns(os.environ.get("COLUMNS")) or _terminal_columns(stream)
    return Console(file=file, width=columns or WIDE_TERMINAL)


def _columns(value: str | None) -> int | None:
    """A usable ``COLUMNS`` value: a positive whole number, else ``None``."""
    return int(value) if value and value.isdigit() and int(value) > 0 else None


def _terminal_columns(stream: TextIO) -> int | None:
    """Width of the terminal behind ``stream``, or ``None`` when there is none."""
    try:
        return os.get_terminal_size(stream.fileno()).columns or None
    except (AttributeError, OSError, ValueError):
        return None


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


def finding_location(finding) -> str:
    """``line:column`` of a finding, or just the line when the column is unknown."""
    return f"{finding.line}:{finding.col}" if finding.col else str(finding.line)


def finding_columns(report: ScanReport, width: int) -> list[tuple[str, int]]:
    """Header and width in characters of each column of the findings table.

    The widths add up, with the space around them, to exactly ``width``. Meant for
    ``width >= LIST_BELOW``; narrower consoles get the list instead.
    """
    line_width = max(
        4, max((len(finding_location(finding)) for finding in report.findings), default=0)
    )
    wide = width >= REMEDIATION_COLUMN_FROM
    # Everything that is not a path or a message comes off the top.
    spare = width - _padding(6 if wide else 5) - line_width - RULE_WIDTH - SEVERITY_WIDTH
    file_width = min(FILE_WIDTH, max((len(finding.file) for finding in report.findings), default=4))
    room = 30 if wide else 20
    file_width = min(file_width, max(4, spare - room))
    message_width = spare - file_width
    columns = [("File", file_width), ("Line", line_width), ("Rule", RULE_WIDTH)]
    columns.append(("Severity", SEVERITY_WIDTH))
    if wide:
        remediation_width = min(40, message_width * 45 // 100)
        columns.append(("Message", message_width - remediation_width))
        columns.append(("Remediation", remediation_width))
    else:
        columns.append(("Message", message_width))
    return columns


def rule_columns(rules: list[Rule], width: int) -> list[tuple[str, int]]:
    """Header and width in characters of each column of the rules table.

    As with :func:`finding_columns`, the widths add up, with the space around
    them, to exactly ``width``.
    """
    spare = width - _padding(5) - RULE_WIDTH - SEVERITY_WIDTH
    scans_width = 16 if width >= 120 else 12
    category_width = min(24, max(6, (spare - scans_width) // 3))
    return [
        ("Rule", RULE_WIDTH),
        ("Severity", SEVERITY_WIDTH),
        ("Category", category_width),
        ("Detects", spare - scans_width - category_width),
        ("Scans", scans_width),
    ]


def _padding(columns: int) -> int:
    return COLUMN_SPACES * columns + 1


def render_terminal_report(report: ScanReport, console: Console) -> None:
    """Print the summary banner, the findings, warnings and the pass/fail verdict."""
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

    if not report.findings:
        console.print("No findings.", style="green")
    elif console.width < LIST_BELOW:
        _print_findings_as_list(report, console)
    else:
        columns = finding_columns(report, console.width)
        console.print(_findings_table(report, columns))
        if not any(header == "Remediation" for header, _ in columns):
            _print_remediation_legend(report, console)

    for warning in report.warnings:
        console.print(f"warning: {warning}", style="yellow")

    verdict = Text()
    if exit_code:
        failing = sum(
            counts[severity] for severity in Severity if severity.rank >= report.fail_on.rank
        )
        verdict.append("FAIL", style="bold red")
        verdict.append(f"  {failing} finding(s) at or above {report.fail_on.value} (exit code 1)")
    else:
        verdict.append("PASS", style="bold green")
        verdict.append(f"  no findings at or above {report.fail_on.value} (exit code 0)")
    console.print(verdict)


def render_terminal_rules(rules: list[Rule], console: Console) -> None:
    """Print the rule catalog as a table, or as a list on a very narrow console."""
    if console.width < LIST_BELOW:
        for rule in rules:
            _print_rule_as_list_item(rule, console)
        return
    table = _table(rule_columns(rules, console.width), title=f"{len(rules)} built-in rule(s)")
    for rule in rules:
        table.add_row(
            Text(rule.id, style=SEVERITY_STYLE[rule.severity]),
            Text(rule.severity.value.upper(), style=SEVERITY_STYLE[rule.severity]),
            rule.category,
            rule.title,
            ", ".join(rule_coverage(rule.id)),
        )
    console.print(table)


def _indented(renderable: Text | Table | str) -> Padding:
    """``renderable`` moved two spaces right; its wrapped lines continue under it."""
    return Padding(renderable, pad=(0, 0, 0, 2))


def _table(columns: list[tuple[str, int]], title: str, right: tuple[str, ...] = ()) -> Table:
    """An empty table with one fixed-width column per ``(header, width)``."""
    table = Table(box=box.SIMPLE_HEAVY, header_style="bold", title=title, title_style="bold")
    for header, width in columns:
        table.add_column(
            header, width=width, overflow="fold", justify="right" if header in right else None
        )
    return table


def _findings_table(report: ScanReport, columns: list[tuple[str, int]]) -> Table:
    """One row per finding: where it is, the rule, how severe, what is wrong, the fix."""
    table = _table(columns, title=f"{len(report.findings)} finding(s)", right=("Line",))
    for finding in report.findings:
        style = SEVERITY_STYLE[finding.severity]
        cells = {
            "File": finding.file,
            "Line": finding_location(finding),
            "Rule": Text(finding.rule_id, style=style),
            "Severity": Text(finding.severity.value.upper(), style=style),
            "Message": finding.message,
            "Remediation": Text(finding.remediation or "", style="dim"),
        }
        table.add_row(*(cells[header] for header, _ in columns))
    return table


def _print_remediation_legend(report: ScanReport, console: Console) -> None:
    """The fix for each rule found, once, under a table with no room for it.

    The fixes are two columns of a borderless grid: the rule id, and the text
    wrapped under itself instead of under the id.
    """
    console.print("Remediation", style="bold")
    found = sorted({finding.rule_id for finding in report.findings})
    fixes = Table.grid(padding=(0, 2))
    fixes.add_column(width=RULE_WIDTH)
    # The padding puts two spaces after the id; the indent adds two more.
    fixes.add_column(width=console.width - RULE_WIDTH - 4)
    rules = sorted((RULES[rule_id] for rule_id in found), key=lambda rule: -rule.severity.rank)
    for rule in rules:
        fixes.add_row(Text(rule.id, style=SEVERITY_STYLE[rule.severity]), rule.remediation)
    console.print(_indented(fixes))


def _print_findings_as_list(report: ScanReport, console: Console) -> None:
    """One paragraph per finding, for a console too narrow for the table."""
    for finding in report.sorted_findings():
        head = Text()
        padded = f"{finding.severity.value.upper():{SEVERITY_WIDTH}}"
        head.append(padded, style=SEVERITY_STYLE[finding.severity])
        head.append(f" {finding.rule_id}  ")
        head.append(f"{finding.file}:{finding_location(finding)}", style="bold")
        console.print(head)
        console.print(_indented(finding.message))
        if finding.remediation:
            console.print(_indented(Text(f"Fix: {finding.remediation}", style="dim")))


def _print_rule_as_list_item(rule: Rule, console: Console) -> None:
    head = Text()
    head.append(rule.id, style=SEVERITY_STYLE[rule.severity])
    head.append(f" {rule.severity.value.upper()}  ")
    head.append(rule.category, style="bold")
    console.print(head)
    console.print(_indented(rule.title))
    console.print(_indented(Text(f"Scans: {', '.join(rule_coverage(rule.id))}", style="dim")))
