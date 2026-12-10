"""Report rendering: terminal, JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

import json
from collections.abc import Iterable

from mcp_guard.detectors import rule_coverage
from mcp_guard.models import Rule, ScanReport
from mcp_guard.output.markdown import report_markdown, rules_markdown
from mcp_guard.output.sarif import to_sarif
from mcp_guard.output.terminal import new_console, render_terminal_report, render_terminal_rules

JSON_SCHEMA_VERSION = 1
"""Bump when the layout of the JSON report changes incompatibly."""


def render(report: ScanReport, fmt: str) -> str:
    """Render ``report`` in a machine-readable ``fmt``: ``json``, ``markdown`` or ``sarif``."""
    if fmt == "json":
        return to_json(report)
    if fmt == "markdown":
        return report_markdown(report)
    if fmt == "sarif":
        return json.dumps(to_sarif(report), indent=2) + "\n"
    raise ValueError(f"unsupported output format: {fmt}")


def to_json(report: ScanReport) -> str:
    """Render ``report`` as a JSON document."""
    data = report.model_dump(mode="json")
    data = {
        "schema_version": JSON_SCHEMA_VERSION,
        **{key: data[key] for key in ("tool", "version", "generated_at")},
        "target": data["target"],
        "fail_on": data["fail_on"],
        "exit_code": report.exit_code(),
        "rules": data["rule_ids"],
        "files_scanned": data["files_scanned"],
        "files": data["files"],
        "summary": {**report.counts(), "total": len(report.findings)},
        "findings": data["findings"],
        "warnings": data["warnings"],
    }
    return json.dumps(data, indent=2) + "\n"


def render_rules(rules: Iterable[Rule], fmt: str) -> str:
    """Render the rule catalog in a machine-readable ``fmt``: ``json`` or ``markdown``."""
    if fmt == "markdown":
        return rules_markdown(list(rules))
    if fmt == "json":
        return (
            json.dumps(
                [
                    {**rule.model_dump(mode="json"), "applies_to": list(rule_coverage(rule.id))}
                    for rule in rules
                ],
                indent=2,
            )
            + "\n"
        )
    raise ValueError(f"unsupported output format: {fmt}")


def print_report(report: ScanReport) -> None:
    """Print ``report`` to stdout as a human-readable table."""
    render_terminal_report(report, new_console())


def print_rules(rules: Iterable[Rule]) -> None:
    """Print the rule catalog to stdout as a table."""
    render_terminal_rules(list(rules), new_console())


__all__ = [
    "JSON_SCHEMA_VERSION",
    "new_console",
    "print_report",
    "print_rules",
    "render",
    "render_rules",
    "render_terminal_report",
    "to_json",
    "to_sarif",
]
