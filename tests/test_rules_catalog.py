"""The rule catalog must match the brief (TASK-001) and back every finding."""

from __future__ import annotations

import re

import pytest

from mcp_guard.detectors import rule_coverage
from mcp_guard.models import FailOn, Finding, Rule, ScanReport, Severity
from mcp_guard.rules import CATEGORIES, RULE_IDS, RULES, get_rule, parse_rule_ids

BRIEF = {
    "MCP001": (Severity.HIGH, "Permissions"),
    "MCP002": (Severity.HIGH, "Permissions"),
    "MCP003": (Severity.HIGH, "Permissions"),
    "MCP004": (Severity.CRITICAL, "Secrets"),
    "MCP005": (Severity.HIGH, "Secrets"),
    "MCP006": (Severity.MEDIUM, "Secrets"),
    "MCP007": (Severity.HIGH, "Transport & supply chain"),
    "MCP008": (Severity.MEDIUM, "Transport & supply chain"),
    "MCP009": (Severity.LOW, "Transport & supply chain"),
    "MCP010": (Severity.CRITICAL, "Execution sinks"),
    "MCP011": (Severity.CRITICAL, "Execution sinks"),
    "MCP012": (Severity.HIGH, "Execution sinks"),
    "MCP013": (Severity.CRITICAL, "Tool poisoning"),
    "MCP014": (Severity.HIGH, "Tool poisoning"),
    "MCP015": (Severity.MEDIUM, "Tool poisoning"),
}
"""Rule id -> (severity, category) as specified in the brief."""


def _finding(severity: Severity) -> Finding:
    return Finding(
        rule_id="MCP001",
        severity=severity,
        category="Permissions",
        message="unrestricted grant",
        file="mcp.json",
        line=3,
    )


# --------------------------------------------------------------------------- catalog


def test_catalog_is_the_fifteen_brief_rules_in_order() -> None:
    assert tuple(f"MCP{number:03d}" for number in range(1, 16)) == RULE_IDS


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_severity_and_category_match_the_brief(rule_id: str) -> None:
    rule = RULES[rule_id]
    assert (rule.severity, rule.category) == BRIEF[rule_id]


def test_categories_come_in_brief_order() -> None:
    assert CATEGORIES == (
        "Permissions",
        "Secrets",
        "Transport & supply chain",
        "Execution sinks",
        "Tool poisoning",
    )


def test_get_rule_looks_up_by_id() -> None:
    assert get_rule("MCP004") is RULES["MCP004"]
    with pytest.raises(KeyError):
        get_rule("MCP016")


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_rule_help_is_complete(rule_id: str) -> None:
    rule = RULES[rule_id]
    for text in (rule.title, rule.description, rule.remediation):
        assert text.strip() == text and "\n" not in text
    assert len(rule.title) <= 60 and not rule.title.endswith("."), "title is a table label"
    assert rule.description.endswith(".") and rule.remediation.endswith(".")
    assert len(rule.description) > len(rule.title)
    assert re.fullmatch(r"[A-Z][A-Za-z0-9]*", rule.name), "name must be a SARIF rule name"
    assert isinstance(rule, Rule)


@pytest.mark.parametrize("rule_id", RULE_IDS)
def test_every_rule_is_implemented(rule_id: str) -> None:
    assert rule_coverage(rule_id), f"no detector reports {rule_id}"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("MCP001", ["MCP001"]),
        ("mcp001, MCP002", ["MCP001", "MCP002"]),
        (" MCP004 , ,mcp004,", ["MCP004"]),
        ("MCP001, MCP003,MCP003", ["MCP001", "MCP003"]),
        ("", []),
    ],
)
def test_parse_rule_ids_is_case_insensitive_and_deduplicating(
    value: str, expected: list[str]
) -> None:
    assert parse_rule_ids(value) == expected


def test_parse_rule_ids_rejects_unknown_ids() -> None:
    with pytest.raises(ValueError, match="unknown rule 'MCP999'"):
        parse_rule_ids("MCP001,MCP999")


# --------------------------------------------------------------- severity and thresholds


@pytest.mark.parametrize("threshold", list(FailOn))
@pytest.mark.parametrize("severity", list(Severity))
def test_exit_code_is_1_at_or_above_the_threshold(severity: Severity, threshold: FailOn) -> None:
    report = ScanReport(target=".", fail_on=threshold, findings=[_finding(severity)])
    expected = int(threshold is not FailOn.NONE and severity.rank >= threshold.rank)
    assert report.exit_code() == expected


def test_exit_code_is_0_without_findings_at_every_threshold() -> None:
    for threshold in FailOn:
        assert ScanReport(target=".", fail_on=threshold).exit_code() == 0


def test_exit_code_defaults_to_high() -> None:
    report = ScanReport(target=".", findings=[_finding(Severity.MEDIUM)])
    assert report.fail_on is FailOn.HIGH
    assert report.exit_code() == 0
    assert report.exit_code(FailOn.MEDIUM) == 1


def test_counts_max_severity_and_ordering() -> None:
    low, high = _finding(Severity.LOW), _finding(Severity.HIGH)
    report = ScanReport(target=".", findings=[low, low, high])
    assert report.counts() == {
        Severity.CRITICAL: 0,
        Severity.HIGH: 1,
        Severity.MEDIUM: 0,
        Severity.LOW: 2,
    }
    assert report.max_severity() is Severity.HIGH
    assert report.sorted_findings()[0] is high
    assert ScanReport(target=".").max_severity() is None
