"""SARIF 2.1.0 output for GitHub Code Scanning and other SARIF consumers.

The relevant slice of the SARIF schema is modelled with pydantic (camelCase
aliases, unknown fields rejected), so a structurally invalid report cannot be
produced by accident.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import Literal
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from mcp_guard import __version__ as _VERSION
from mcp_guard.models import INFORMATION_URI, TOOL_NAME, Finding, Rule, ScanReport, Severity
from mcp_guard.rules import RULES, RULE_IDS

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
MAX_RESULTS = 25_000
"""GitHub rejects runs with more results than this."""

Level = Literal["none", "note", "warning", "error"]

_LEVEL: dict[Severity, Level] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.1",
    Severity.HIGH: "7.5",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "2.0",
}
_PRECISION = {
    "MCP004": "very-high",
    **dict.fromkeys(
        ("MCP001", "MCP002", "MCP003", "MCP005", "MCP007", "MCP008", "MCP009", "MCP010", "MCP011"),
        "high",
    ),
    **dict.fromkeys(("MCP006", "MCP012", "MCP013", "MCP014", "MCP015"), "medium"),
}
"""How often a rule is right when it fires, for consumers that rank results."""


class _Sarif(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")


class Message(_Sarif):
    text: str


class ArtifactLocation(_Sarif):
    uri: str
    uri_base_id: str | None = None
    description: Message | None = None


class ArtifactContent(_Sarif):
    text: str


class Region(_Sarif):
    start_line: int = Field(ge=1)
    start_column: int = Field(ge=1)
    end_line: int = Field(ge=1)
    end_column: int = Field(ge=1)
    snippet: ArtifactContent | None = None


class PhysicalLocation(_Sarif):
    artifact_location: ArtifactLocation
    region: Region | None = None


class Location(_Sarif):
    physical_location: PhysicalLocation


class Result(_Sarif):
    rule_id: str
    rule_index: int = Field(ge=0)
    level: Level
    message: Message
    locations: list[Location] = Field(min_length=1)
    partial_fingerprints: dict[str, str]


class ReportingConfiguration(_Sarif):
    level: Level


class ReportingDescriptor(_Sarif):
    id: str
    name: str
    short_description: Message
    full_description: Message
    help: Message
    help_uri: str | None = None
    default_configuration: ReportingConfiguration
    properties: dict[str, object]


class ToolComponent(_Sarif):
    name: str
    version: str
    semantic_version: str
    information_uri: str
    rules: list[ReportingDescriptor]


class Tool(_Sarif):
    driver: ToolComponent


class Notification(_Sarif):
    level: Level
    message: Message
    descriptor: ReportingDescriptor | None = None


class Invocation(_Sarif):
    execution_successful: bool
    end_time_utc: str
    tool_execution_notifications: list[Notification] | None = None


class Run(_Sarif):
    tool: Tool
    invocations: list[Invocation]
    original_uri_base_ids: dict[str, ArtifactLocation]
    column_kind: Literal["utf16CodeUnits"] = "utf16CodeUnits"
    results: list[Result]
    properties: dict[str, object] | None = None


class SarifLog(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    schema_: str = Field(alias="$schema")
    version: str
    runs: list[Run] = Field(min_length=1, max_length=1)


def to_sarif(report: ScanReport) -> dict:
    """Render ``report`` as a SARIF 2.1.0 log (plain Python data, ready to serialise)."""
    rules = _declared_rules(report)
    indexes = {rule.id: index for index, rule in enumerate(rules)}
    base = _uri_base(report.target)
    findings = report.findings
    omitted = max(len(findings) - MAX_RESULTS, 0)
    seen: Counter[tuple[str, str]] = Counter()
    results = []
    for finding in findings[:MAX_RESULTS]:
        line_hash = _line_hash(finding, seen)
        snippet = ArtifactContent(text=finding.snippet) if finding.snippet else None
        results.append(
            Result(
                rule_id=finding.rule_id,
                rule_index=indexes[finding.rule_id],
                level=_LEVEL[finding.severity],
                message=Message(text=finding.message),
                locations=[
                    Location(
                        physical_location=PhysicalLocation(
                            artifact_location=ArtifactLocation(
                                uri=_uri(finding.file, base), uri_base_id="SRCROOT"
                            ),
                            region=Region(
                                start_line=max(finding.line, 1),
                                start_column=max(finding.col, 1),
                                end_line=max(finding.line, 1),
                                end_column=max(finding.col, 1) + 1,
                                snippet=snippet,
                            ),
                        )
                    )
                ],
                partial_fingerprints={"primaryLocationLineHash": line_hash},
            )
        )
    log = SarifLog(
        schema_=SARIF_SCHEMA,
        version=SARIF_VERSION,
        runs=[
            Run(
                tool=Tool(driver=_driver(rules)),
                invocations=[
                    Invocation(
                        execution_successful=True,
                        end_time_utc=report.generated_at.replace("+00:00", "Z"),
                        tool_execution_notifications=[
                            Notification(level="warning", message=Message(text=warning))
                            for warning in report.warnings
                        ]
                        or None,
                    )
                ],
                original_uri_base_ids={
                    "SRCROOT": ArtifactLocation(
                        uri="%SRCROOT%/",
                        description=Message(text="Root of the repository that was scanned."),
                    )
                },
                results=results,
                properties={"mcp-guard/omitted-results": omitted} if omitted else None,
            )
        ],
    )
    return log.model_dump(mode="json", by_alias=True, exclude_none=True)


def _declared_rules(report: ScanReport) -> list[Rule]:
    """Catalog rules that were enabled or that a finding references, in catalog order.

    A result's ``ruleIndex`` must point at a declared rule, so the driver never
    lists fewer rules than the results need, whatever the report says was enabled.
    """
    referenced = {finding.rule_id for finding in report.findings}
    unknown = referenced.difference(RULE_IDS)
    if unknown:
        raise ValueError(f"findings reference rules that are not in the catalog: {', '.join(sorted(unknown))}")
    wanted = set(report.rule_ids) | referenced
    return [RULES[rule_id] for rule_id in RULE_IDS if rule_id in wanted]


def _driver(rules: list[Rule]) -> ToolComponent:
    return ToolComponent(
        name=TOOL_NAME,
        version=_VERSION,
        semantic_version=_VERSION,
        information_uri=INFORMATION_URI,
        rules=[
            ReportingDescriptor(
                id=rule.id,
                name=rule.name,
                short_description=Message(text=rule.title),
                full_description=Message(text=rule.description),
                help=Message(text=rule.remediation),
                help_uri=f"{INFORMATION_URI}/blob/main/README.md#{rule.id.lower()}",
                default_configuration=ReportingConfiguration(level=_LEVEL[rule.severity]),
                properties={
                    "tags": ["security", "mcp", _tag(rule.category), rule.severity.value],
                    "precision": _PRECISION.get(rule.id, "medium"),
                    "security-severity": _SECURITY_SEVERITY[rule.severity],
                },
            )
            for rule in rules
        ],
    )


def _uri_base(target: str) -> PurePosixPath:
    """Prefix that turns a path relative to the scanned target into one relative to
    the repository root: SARIF consumers map URIs onto the repository checkout.

    The root is the nearest ``.git`` above the target, or the working directory.
    """
    resolved = Path(target).resolve()
    for root in (resolved, *resolved.parents):
        if (root / ".git").exists():
            return PurePosixPath(resolved.relative_to(root).as_posix())
    try:
        return PurePosixPath(resolved.relative_to(Path.cwd().resolve()).as_posix())
    except ValueError:  # target is outside both the checkout and the working directory
        return PurePosixPath(".")


def _uri(path: str, base: PurePosixPath) -> str:
    """Repository-relative URI with reserved characters percent-encoded."""
    return quote((base / path).as_posix(), safe="/-._~")


def _line_hash(finding: Finding, seen: Counter[tuple[str, str]]) -> str:
    """Stable per-line fingerprint built from the *redacted* snippet, never from a secret.

    Identical lines carrying several findings of one rule get distinct suffixes.
    """
    basis = finding.snippet or finding.message
    digest = hashlib.sha256(f"{finding.rule_id}|{basis}".encode()).hexdigest()[:20]
    seen[(finding.rule_id, basis)] += 1
    return f"{digest}:{seen[(finding.rule_id, basis)]}"


def _tag(category: str) -> str:
    return category.replace(" ", "-").replace("&", "and").lower()
