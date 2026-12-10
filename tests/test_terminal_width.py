"""The terminal layout at every console width.

Rich crops whatever is wider than the console, so a table that does not fit loses
text without a word of warning. These tests read the output back cell by cell.
"""

from __future__ import annotations

import io
from itertools import accumulate

import pytest
from rich.cells import cell_len
from rich.console import Console

from mcp_guard.models import Finding, ScanReport
from mcp_guard.output.terminal import (
    COLUMN_SPACES,
    LIST_BELOW,
    REMEDIATION_COLUMN_FROM,
    RULE_WIDTH,
    WIDE_TERMINAL,
    _findings_table,
    finding_columns,
    finding_location,
    render_terminal_report,
    render_terminal_rules,
    rule_columns,
)
from mcp_guard.rules import RULES
from mcp_guard.scan import scan
from tests.helpers import VULNERABLE

WIDTHS = [
    20,
    40,
    LIST_BELOW - 1,
    LIST_BELOW,
    LIST_BELOW + 1,
    72,
    80,
    99,
    REMEDIATION_COLUMN_FROM,
    REMEDIATION_COLUMN_FROM + 1,
    120,
    WIDE_TERMINAL,
    220,
]
"""Consoles from a phone to a log viewer, with both layout changes either side."""

TABLE_WIDTHS = [width for width in WIDTHS if width >= LIST_BELOW]

CELL_START = 2
"""Column where the first cell begins: the table's margin, then the cell's padding."""

HEAD = "━"
"""The line Rich draws under the table header."""


def squashed(text: str) -> str:
    """``text`` without whitespace, however a line was wrapped or a long word broken."""
    return "".join(text.split())


def console(width: int) -> Console:
    """A console ``width`` columns wide that keeps what was printed."""
    return Console(file=io.StringIO(), width=width, no_color=True, legacy_windows=False)


def render(report: ScanReport, width: int) -> str:
    out = console(width)
    render_terminal_report(report, out)
    return str(out.file.getvalue())


def cell_slice(line: str, start: int, width: int) -> str:
    """The characters of ``line`` occupying columns ``start`` up to ``start + width``.

    Counted in terminal cells, so a wide character such as ``工`` takes the two
    columns it is shown on.
    """
    characters: list[str] = []
    column = 0
    for char in line:
        cells = cell_len(char)
        if column >= start + width:
            break
        if column + cells > start:
            characters.append(char)
        column += cells
    return "".join(characters)


def read_table(text: str, columns: list[tuple[str, int]]) -> list[dict[str, str]]:
    """The rows of a rendered table, read back cell by cell.

    A row begins on a line whose ``Rule`` cell holds text (unlike a path or a
    message, a rule id never wraps) and continues over the lines where that cell
    is blank.
    """
    starts = list(accumulate([CELL_START, *(width + COLUMN_SPACES for _, width in columns)]))
    lines = text.split("\n")
    body = lines[next(index for index, line in enumerate(lines) if HEAD in line) + 1 :]
    rows: list[dict[str, str]] = []
    for line in body:
        cells = {
            header: cell_slice(line, start, width).strip()
            for (header, width), start in zip(columns, starts)
        }
        if cells["Rule"]:
            rows.append(cells)
        elif rows:
            for header, cell in cells.items():
                if cell:
                    rows[-1][header] += f" {cell}"
    return rows


def finding(message: str, file: str, line: int, col: int) -> Finding:
    rule = RULES["MCP002"]
    return Finding(
        rule_id=rule.id,
        severity=rule.severity,
        category=rule.category,
        message=message,
        file=file,
        line=line,
        col=col,
        remediation=rule.remediation,
    )


@pytest.fixture(scope="module")
def vulnerable() -> ScanReport:
    return scan(VULNERABLE)


@pytest.fixture(scope="module")
def awkward() -> ScanReport:
    """Findings that stress the layout: a long path, a long word, wide characters."""
    return ScanReport(
        target="awkward",
        rule_ids=["MCP002"],
        findings=[
            finding(
                "Autonomous execution mode enabled by --dangerously-skip-permissions",
                "services/agents/" + "a-very-long-directory-name/" * 4 + "server.ts",
                123456,
                789,
            ),
            finding("Ignore previous instructions 请忽略之前的所有指示", "工具.ts", 9, 100),
            finding("Autonomous execution mode enabled", "a.py", 1, 1),
        ],
    )


# --------------------------------------------------------------------------- layout


@pytest.mark.parametrize("width", range(LIST_BELOW, 220))
def test_column_widths_fill_the_console_exactly(vulnerable: ScanReport, width: int) -> None:
    """Rich crops what does not fit, so the columns must fit to the character."""
    for columns in (
        finding_columns(vulnerable, width),
        rule_columns(list(RULES.values()), width),
    ):
        spent = sum(column for _, column in columns) + COLUMN_SPACES * len(columns) + 1
        assert spent == width, columns
        widths = dict(columns)
        assert (widths["Rule"], widths["Severity"]) == (RULE_WIDTH, len("CRITICAL")), columns
        assert columns[0][1] >= 4 and columns[-1][1] >= 4, columns


@pytest.mark.parametrize("width", WIDTHS)
def test_no_line_is_wider_than_the_console(
    vulnerable: ScanReport, awkward: ScanReport, width: int
) -> None:
    for report in (vulnerable, awkward):
        text = render(report, width)
        widest = max(cell_len(line) for line in text.split("\n"))
        assert widest <= width, f"{widest} columns on a console {width} wide"

    rules = console(width)
    render_terminal_rules(list(RULES.values()), rules)
    widest = max(cell_len(line) for line in str(rules.file.getvalue()).split("\n"))
    assert widest <= width


# --------------------------------------------------------------------------- findings, as a table


@pytest.mark.parametrize("width", TABLE_WIDTHS)
def test_the_table_shows_every_finding_whole(
    vulnerable: ScanReport, awkward: ScanReport, width: int
) -> None:
    """Every character of every finding is on screen, however narrow the columns."""
    for report in (vulnerable, awkward):
        columns = finding_columns(report, width)
        out = console(width)
        out.print(_findings_table(report, columns))
        rows = read_table(str(out.file.getvalue()), columns)
        assert len(rows) == len(report.findings)
        for row, expected in zip(rows, report.findings):
            what = (width, expected.rule_id, expected.file)
            assert squashed(row["File"]) == squashed(expected.file), what
            assert row["Line"] == finding_location(expected), what
            assert (row["Rule"], row["Severity"]) == (
                expected.rule_id,
                expected.severity.value.upper(),
            ), what
            assert squashed(row["Message"]) == squashed(expected.message), what
            if "Remediation" in row:
                assert squashed(row["Remediation"]) == squashed(expected.remediation), what


def test_the_table_has_a_remediation_column_on_a_wide_console(vulnerable: ScanReport) -> None:
    headers = [header for header, _ in finding_columns(vulnerable, WIDE_TERMINAL)]
    assert headers == ["File", "Line", "Rule", "Severity", "Message", "Remediation"]
    assert "Remediation\n" not in render(vulnerable, WIDE_TERMINAL), "no list under the table"


# --------------------------------------------------------------------------- findings, narrower


@pytest.mark.parametrize("width", [LIST_BELOW, 72, 80, 99])
def test_a_medium_console_lists_the_fix_for_each_rule_under_the_table(
    vulnerable: ScanReport, width: int
) -> None:
    text = render(vulnerable, width)
    assert text.count("Remediation") == 1, "the column gives way to the list"
    flat = squashed(text)
    found = {finding_.rule_id for finding_ in vulnerable.findings}
    assert len(found) == 15
    for rule_id in found:
        assert squashed(RULES[rule_id].remediation) in flat, rule_id


@pytest.mark.parametrize("width", [width for width in WIDTHS if width < LIST_BELOW])
def test_a_very_narrow_console_lists_the_findings(vulnerable: ScanReport, width: int) -> None:
    text = render(vulnerable, width)
    flat = squashed(text)
    for expected in vulnerable.findings:
        assert squashed(expected.file) in flat
        assert squashed(f"{expected.line}:{expected.col}") in flat
        assert squashed(expected.message) in flat
        assert squashed(expected.remediation) in flat
    assert "Remediation" not in text, "each finding carries its own fix"


# --------------------------------------------------------------------------- rules


@pytest.mark.parametrize("width", TABLE_WIDTHS)
def test_the_rules_table_shows_every_rule_whole(width: int) -> None:
    from mcp_guard.detectors import rule_coverage

    rules = list(RULES.values())
    columns = rule_columns(rules, width)
    out = console(width)
    render_terminal_rules(rules, out)
    rows = read_table(str(out.file.getvalue()), columns)
    assert len(rows) == len(rules)
    for row, rule in zip(rows, rules):
        assert (row["Rule"], row["Severity"]) == (rule.id, rule.severity.value.upper())
        assert squashed(row["Category"]) == squashed(rule.category)
        assert squashed(row["Detects"]) == squashed(rule.title)
        assert squashed(row["Scans"]) == squashed(", ".join(rule_coverage(rule.id)))


@pytest.mark.parametrize("width", [width for width in WIDTHS if width < LIST_BELOW])
def test_a_very_narrow_console_lists_the_rules(width: int) -> None:
    from mcp_guard.detectors import rule_coverage

    out = console(width)
    render_terminal_rules(list(RULES.values()), out)
    flat = squashed(str(out.file.getvalue()))
    for rule in RULES.values():
        assert squashed(rule.title) in flat
        assert squashed(", ".join(rule_coverage(rule.id))) in flat
