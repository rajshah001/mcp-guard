"""Data models shared by the scanner, the CLI and every output formatter."""

from __future__ import annotations

import enum
from datetime import UTC, datetime

from pydantic import BaseModel, Field

from mcp_guard import __version__

TOOL_NAME = "mcp-guard"
"""Name reported to humans and to SARIF consumers."""

INFORMATION_URI = "https://github.com/rajshah001/mcp-guard"


class Severity(enum.StrEnum):
    """Finding severity, ordered from most to least severe."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        """Higher is more severe."""
        return _SEVERITY_RANK[self]


class FailOn(enum.StrEnum):
    """Minimum severity that makes ``mcp-guard scan`` exit with code 1."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"

    @property
    def rank(self) -> int:
        """Higher is stricter; ``none`` never fails."""
        return _FAIL_ON_RANK[self]


_SEVERITY_RANK = {Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}
_FAIL_ON_RANK = {FailOn.NONE: 0, **{FailOn(s.value): r for s, r in _SEVERITY_RANK.items()}}


class Rule(BaseModel, frozen=True):
    """Declarative catalog entry for one detection rule."""

    id: str
    name: str
    severity: Severity
    category: str
    title: str
    description: str
    remediation: str


class Finding(BaseModel):
    """One detected issue at one location."""

    rule_id: str
    severity: Severity
    category: str
    message: str
    file: str
    line: int = Field(ge=0)
    """1-based line number; ``0`` when the location is unknown."""
    col: int = Field(default=0, ge=0)
    """1-based column; ``0`` when unknown."""
    snippet: str | None = None
    """Trimmed source line with secret values redacted."""
    remediation: str | None = None


class FileRecord(BaseModel):
    """Bookkeeping for one scanned file."""

    path: str
    kind: str
    size: int
    parsed: bool = True
    """False when a config file could not be parsed (text rules still ran)."""
    detail: str | None = None


class ScanReport(BaseModel):
    """Complete result of one ``scan`` invocation."""

    target: str
    fail_on: FailOn = FailOn.HIGH
    """Minimum severity that makes the scan exit with code 1."""
    rule_ids: list[str] = Field(default_factory=list)
    """Rules that were enabled for this scan, in catalog order."""
    tool: str = TOOL_NAME
    version: str = __version__
    generated_at: str = Field(
        default_factory=lambda: datetime.now(UTC).isoformat(timespec="seconds")
    )
    files_scanned: int = 0
    files: list[FileRecord] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def enabled_rules(self) -> list[Rule]:
        """Catalog entries of the rules enabled for this scan."""
        from mcp_guard.rules import RULES  # imported here: the catalog imports this module

        return [RULES[rule_id] for rule_id in self.rule_ids]

    def counts(self) -> dict[Severity, int]:
        """Number of findings per severity, including zero counts."""
        found = [f.severity for f in self.findings]
        return {severity: found.count(severity) for severity in Severity}

    def max_severity(self) -> Severity | None:
        """Highest severity among the findings, or ``None`` when there are none."""
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    def exit_code(self, fail_on: FailOn | None = None) -> int:
        """``1`` when a finding is at or above the threshold, otherwise ``0``."""
        threshold = fail_on if fail_on is not None else self.fail_on
        top = self.max_severity()
        if top is None or threshold is FailOn.NONE or top.rank < threshold.rank:
            return 0
        return 1

    def sorted_findings(self) -> list[Finding]:
        """Findings ordered by severity, then file, then line."""
        return sorted(self.findings, key=lambda f: (-f.severity.rank, f.file, f.line, f.rule_id))
