"""Markdown output for the scan report and the rule catalog."""

from __future__ import annotations

from mcp_guard.detectors import rule_coverage
from mcp_guard.models import Rule, ScanReport, Severity

_LABEL = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
}


def report_markdown(report: ScanReport) -> str:
    """Render ``report`` as a GitHub-flavored Markdown document."""
    counts = report.counts()
    lines = [
        "# mcp-guard report",
        "",
        f"- Target: `{_cell(report.target)}`",
        f"- Files scanned: {report.files_scanned}",
        f"- Threshold: `{report.fail_on.value}` (exit code {report.exit_code()})",
        "",
        "| Critical | High | Medium | Low | Total |",
        "| ---: | ---: | ---: | ---: | ---: |",
        "| "
        + " | ".join(str(counts[severity]) for severity in Severity)
        + f" | {len(report.findings)} |",
        "",
    ]
    if report.findings:
        lines += [
            "## Findings",
            "",
            "| Severity | Rule | Location | Message | Remediation |",
            "| --- | --- | --- | --- | --- |",
        ]
        for finding in report.findings:
            # A pipe would end the cell even inside the code span (GFM tables).
            name = finding.file.replace("|", "\\|")
            location = f"`{name}:{finding.line}:{finding.col}`"
            lines.append(
                f"| {_LABEL[finding.severity]} | {finding.rule_id} | {location} "
                f"| {_cell(finding.message)} | {_cell(finding.remediation or '')} |"
            )
        lines.append("")
    else:
        lines += ["No findings.", ""]
    if report.warnings:
        lines += ["## Warnings", ""]
        lines += [f"- {_cell(warning)}" for warning in report.warnings]
        lines.append("")
    return "\n".join(lines)


def rules_markdown(rules: list[Rule]) -> str:
    """Render the rule catalog as a Markdown table."""
    lines = [
        "| Rule | Severity | Category | Detects | Scans |",
        "| --- | --- | --- | --- | --- |",
    ]
    for rule in rules:
        scans = ", ".join(rule_coverage(rule.id)) or "-"
        lines.append(
            f"| `{rule.id}` | {_LABEL[rule.severity]} | {_cell(rule.category)} "
            f"| {_cell(rule.title)} | {scans} |"
        )
    return "\n".join(lines) + "\n"


def _cell(text: str) -> str:
    """Escape a string for use inside a Markdown table cell."""
    return " ".join(text.split()).replace("|", "\\|").replace("`", "\\`")
