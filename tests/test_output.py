"""Output formats: terminal table, JSON, Markdown and SARIF 2.1.0."""

from __future__ import annotations

import io
import json
import os
import re
from collections import Counter
from pathlib import Path

import pytest

from mcp_guard import __version__
from mcp_guard.models import Finding, ScanReport
from mcp_guard.output import JSON_SCHEMA_VERSION, render, render_rules, to_json
from mcp_guard.output.markdown import _LABEL, report_markdown, rules_markdown
from mcp_guard.output.sarif import MAX_RESULTS, SARIF_SCHEMA, to_sarif
from mcp_guard.output.terminal import new_console, render_terminal_report, render_terminal_rules
from mcp_guard.rules import RULE_IDS, RULES
from mcp_guard.scan import scan
from tests.helpers import CLEAN, VULNERABLE

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


@pytest.fixture(scope="module")
def vulnerable() -> ScanReport:
    return scan(VULNERABLE)


@pytest.fixture(scope="module")
def clean() -> ScanReport:
    return scan(CLEAN)


def rendered(report: ScanReport) -> str:
    """The terminal report as plain text, 160 columns wide, on a single logical line."""
    from rich.console import Console

    buffer = io.StringIO()
    render_terminal_report(
        report, Console(file=buffer, width=160, no_color=True, legacy_windows=False)
    )
    return " ".join(buffer.getvalue().split()), buffer.getvalue()


def unwrapped(text: str) -> str:
    """``text`` without any whitespace: table cells may fold words at the cell edge."""
    return "".join(text.split())


def cell(text: str) -> str:
    """How ``text`` appears in a Markdown table cell."""
    return " ".join(text.split()).replace("|", "\\|").replace("`", "\\`")


# --------------------------------------------------------------------------- terminal


def test_terminal_report_has_the_banner_the_table_and_the_verdict(vulnerable: ScanReport) -> None:
    flat, text = rendered(vulnerable)
    assert "mcp-guard" in flat and "examples" in flat
    assert "3 file(s) scanned" in flat
    for severity, count in Counter(f.severity.value for f in vulnerable.findings).items():
        assert f"{count} {severity}" in flat
    for column in ("File", "Line", "Rule", "Severity", "Message", "Remediation"):
        assert column in text, f"missing table column {column}"
    for finding in vulnerable.findings:
        # Wrapped cells continue on the next line next to the other columns, so a
        # row is checked by what starts on its first line.
        row = next(
            line
            for line in text.splitlines()
            if finding.file in line
            and f" {finding.line}:{finding.col} " in line  # other findings may share the location
            and finding.rule_id in line
        )
        assert finding.severity.value.upper() in row
        assert unwrapped(finding.message)[:16] in unwrapped(row), row
        assert unwrapped(finding.remediation)[:12] in unwrapped(row), row
    assert "FAIL" in flat and f"exit code {vulnerable.exit_code()}" in flat
    assert len(text.splitlines()) > len(vulnerable.findings), "one table row per finding"


def test_terminal_report_of_a_clean_scan_passes(clean: ScanReport) -> None:
    flat, _ = rendered(clean)
    assert "No findings." in flat
    assert "PASS" in flat and "(exit code 0)" in flat
    assert "FAIL" not in flat


def test_terminal_report_prints_warnings(tmp_path: Path) -> None:
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    (tmp_path / "leaked.txt").write_text(
        "AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8"
    )  # unknown suffix: not scanned
    (tmp_path / "leaked.py").write_text("AWS = 'AKIAIOSFODNN7EXAMPLE'\n", encoding="utf-8")
    flat, _ = rendered(scan(tmp_path))
    assert "warning: broken.json: could not analyze as config" in flat
    assert "AKIAIOSFODNN7EXAMPLE" not in flat, "secrets are redacted in the terminal report too"


def test_rules_table_lists_every_rule() -> None:
    from rich.console import Console

    buffer = io.StringIO()
    render_terminal_rules(list(RULES.values()), Console(file=buffer, width=160, no_color=True))
    text = buffer.getvalue()
    assert "15 built-in rule(s)" in text
    for rule_id, rule in RULES.items():
        assert rule_id in text and rule.title in text and rule.severity.value.upper() in text


@pytest.mark.parametrize(
    ("columns", "expected"),
    [(None, 160), ("", 160), ("0", 160), ("abc", 160), ("100", 100), ("200", 200)],
)
def test_new_console_is_the_terminal_width_or_a_wide_default(
    monkeypatch, columns: str | None, expected: int
) -> None:
    """Piped output is laid out 160 columns wide unless COLUMNS holds a usable width."""
    if columns is None:
        monkeypatch.delenv("COLUMNS", raising=False)
    else:
        monkeypatch.setenv("COLUMNS", columns)
    assert new_console(io.StringIO()).width == expected


# --------------------------------------------------------------------------- JSON


def test_json_report_structure(vulnerable: ScanReport) -> None:
    assert to_json(vulnerable).endswith("\n")
    report = json.loads(to_json(vulnerable))
    assert set(report) == {
        "schema_version",
        "tool",
        "version",
        "generated_at",
        "target",
        "fail_on",
        "exit_code",
        "rules",
        "files_scanned",
        "files",
        "summary",
        "findings",
        "warnings",
    }
    assert report["schema_version"] == JSON_SCHEMA_VERSION
    assert (report["tool"], report["version"]) == ("mcp-guard", __version__)
    assert (report["target"], report["fail_on"], report["exit_code"]) == (
        str(VULNERABLE),
        "high",
        1,
    )
    assert report["rules"] == list(RULE_IDS)
    assert report["files_scanned"] == len(report["files"]) == 3
    assert set(report["files"][0]) == {"path", "kind", "size", "parsed", "detail"}


def test_json_summary_counts_every_severity(vulnerable: ScanReport) -> None:
    report = json.loads(to_json(vulnerable))
    assert set(report["summary"]) == {"critical", "high", "medium", "low", "total"}
    counts = Counter(finding["severity"] for finding in report["findings"])
    assert report["summary"] == {
        "critical": counts["critical"],
        "high": counts["high"],
        "medium": counts["medium"],
        "low": counts["low"],
        "total": len(report["findings"]),
    }


def test_json_findings_carry_every_field(vulnerable: ScanReport) -> None:
    for finding in json.loads(to_json(vulnerable))["findings"]:
        assert set(finding) == {
            "rule_id",
            "severity",
            "category",
            "message",
            "file",
            "line",
            "col",
            "snippet",
            "remediation",
        }
        assert finding["rule_id"] in RULES
        assert finding["severity"] == RULES[finding["rule_id"]].severity.value
        assert finding["line"] >= 1 and finding["col"] >= 1


def test_json_report_of_a_clean_scan(clean: ScanReport) -> None:
    report = json.loads(to_json(clean))
    assert report["findings"] == []
    assert report["summary"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
    assert (report["files_scanned"], report["exit_code"]) == (2, 0)


# --------------------------------------------------------------------------- Markdown


def test_markdown_report_structure(vulnerable: ScanReport) -> None:
    text = report_markdown(vulnerable)
    lines = text.splitlines()
    assert lines[0] == "# mcp-guard report"
    assert "- Files scanned: 3" in lines
    assert "| Critical | High | Medium | Low | Total |" in lines
    header = lines.index("| Severity | Rule | Location | Message | Remediation |")
    assert lines[header + 1] == "| --- | --- | --- | --- | --- |"
    rows = [line for line in lines[header + 2 :] if line.startswith("| ")]
    assert len(rows) == len(vulnerable.findings)
    for finding in vulnerable.findings:
        # Several findings can share a location; the row is found by everything before the message.
        location = f"`{finding.file}:{finding.line}:{finding.col}`"
        start = f"| {_LABEL[finding.severity]} | {finding.rule_id} | {location} | "
        row = next(line for line in rows if line.startswith(start))
        assert cell(finding.message) in row
        assert cell(finding.remediation) in row


def test_markdown_escapes_table_syntax() -> None:
    finding = Finding(
        rule_id="MCP005",
        severity=RULES["MCP005"].severity,
        category="Secrets",
        message='key "a|b"\nsecond line',
        file="a|b.json",
        line=1,
        remediation="use `env|vars`",
    )
    text = report_markdown(
        ScanReport(target=".", findings=[finding], warnings=["bad | file\nhere"])
    )
    row = next(line for line in text.splitlines() if line.startswith("| High |"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 6, "only the five cell separators are unescaped"
    assert "`a\\|b.json:1:0`" in row, "a pipe in a file name cannot end the location cell"
    assert 'key "a\\|b" second line' in row, "newlines are folded and pipes escaped inside cells"
    assert "use \\`env\\|vars\\`" in row
    assert "- bad \\| file here" in text


def test_markdown_report_of_a_clean_scan(clean: ScanReport) -> None:
    text = report_markdown(clean)
    assert "| 0 | 0 | 0 | 0 | 0 |" in text
    assert "No findings." in text
    assert "## Findings" not in text and "## Warnings" not in text


def test_markdown_rules_table() -> None:
    lines = rules_markdown(list(RULES.values())).splitlines()
    assert lines[0] == "| Rule | Severity | Category | Detects | Scans |"
    assert len(lines) == 2 + len(RULES)
    assert (
        lines[2]
        == "| `MCP001` | High | Permissions | Wildcard or unrestricted permission grant | config |"
    )


# --------------------------------------------------------------------------- SARIF 2.1.0


def test_sarif_has_the_top_level_schema_keys(vulnerable: ScanReport) -> None:
    log = to_sarif(vulnerable)
    assert set(log) == {"$schema", "version", "runs"}
    assert log["$schema"] == SARIF_SCHEMA == "https://json.schemastore.org/sarif-2.1.0.json"
    assert log["version"] == "2.1.0"
    assert len(log["runs"]) == 1
    assert json.dumps(log), "serialises to JSON"


def test_sarif_run_describes_the_tool_and_its_rules(vulnerable: ScanReport) -> None:
    run = to_sarif(vulnerable)["runs"][0]
    driver = run["tool"]["driver"]
    assert set(driver) == {"name", "version", "semanticVersion", "informationUri", "rules"}
    assert driver["name"] == "mcp-guard"
    assert driver["version"] == driver["semanticVersion"] == __version__
    assert driver["informationUri"].startswith("https://")
    assert [rule["id"] for rule in driver["rules"]] == list(RULE_IDS)
    for rule, rule_id in zip(driver["rules"], RULE_IDS, strict=True):
        catalog = RULES[rule_id]
        assert set(rule) == {
            "id",
            "name",
            "shortDescription",
            "fullDescription",
            "help",
            "helpUri",
            "defaultConfiguration",
            "properties",
        }
        assert rule["shortDescription"]["text"] == catalog.title
        assert rule["fullDescription"]["text"] == catalog.description
        assert rule["help"]["text"] == catalog.remediation
        assert rule["defaultConfiguration"]["level"] == SARIF_LEVEL[catalog.severity.value]
        assert rule["helpUri"].endswith(f"#{rule_id.lower()}")
        assert rule["properties"]["tags"][0] == "security"


def test_sarif_results_point_at_the_findings(vulnerable: ScanReport) -> None:
    run = to_sarif(vulnerable)["runs"][0]
    assert len(run["results"]) == len(vulnerable.findings)
    for result, finding in zip(run["results"], vulnerable.findings, strict=True):
        assert set(result) == {
            "ruleId",
            "ruleIndex",
            "level",
            "message",
            "locations",
            "partialFingerprints",
        }
        assert result["ruleId"] == finding.rule_id
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["level"] == SARIF_LEVEL[finding.severity.value]
        assert result["message"]["text"] == finding.message
        [location] = result["locations"]
        physical = location["physicalLocation"]
        assert physical["artifactLocation"]["uri"] == f"examples/vulnerable/{finding.file}"
        region = physical["region"]
        assert (region["startLine"], region["startColumn"]) == (finding.line, finding.col)
        assert region["endLine"] == finding.line and region["endColumn"] == finding.col + 1
        assert region["snippet"]["text"] == finding.snippet
        assert result["partialFingerprints"]["primaryLocationLineHash"]


def test_sarif_levels_follow_the_severity() -> None:
    for severity, level in SARIF_LEVEL.items():
        rule_id = next(
            rule_id for rule_id, rule in RULES.items() if rule.severity.value == severity
        )
        finding = Finding(
            rule_id=rule_id,
            severity=RULES[rule_id].severity,
            category=RULES[rule_id].category,
            message="m",
            file="f.py",
            line=1,
        )
        [result] = to_sarif(ScanReport(target=".", findings=[finding]))["runs"][0]["results"]
        assert result["level"] == level


def test_sarif_run_metadata(vulnerable: ScanReport) -> None:
    run = to_sarif(vulnerable)["runs"][0]
    assert run["columnKind"] == "utf16CodeUnits"
    assert run["originalUriBaseIds"]["SRCROOT"]["uri"] == "%SRCROOT%/"
    [invocation] = run["invocations"]
    assert invocation["executionSuccessful"] is True
    assert invocation["endTimeUtc"].endswith("Z")
    assert "toolExecutionNotifications" not in invocation


def test_sarif_of_a_clean_scan_has_no_results(clean: ScanReport) -> None:
    log = to_sarif(clean)
    run = log["runs"][0]
    assert run["results"] == []
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == list(RULE_IDS)


def test_sarif_describes_only_the_enabled_rules(tmp_path: Path) -> None:
    (tmp_path / "mcp.json").write_text(
        '{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "x": "**"}', encoding="utf-8"
    )
    log = to_sarif(scan(tmp_path, rules=["MCP004"]))
    run = log["runs"][0]
    assert [rule["id"] for rule in run["tool"]["driver"]["rules"]] == ["MCP004"]
    assert [result["ruleId"] for result in run["results"]] == ["MCP004"]


def test_sarif_results_are_capped_at_the_github_limit(monkeypatch) -> None:
    monkeypatch.setattr("mcp_guard.output.sarif.MAX_RESULTS", 3)
    report = ScanReport(
        target=".",
        rule_ids=["MCP001"],
        findings=[
            Finding(
                rule_id="MCP001",
                severity=RULES["MCP001"].severity,
                category="c",
                message=f"m{n}",
                file="f",
                line=n,
            )
            for n in range(1, 6)
        ],
    )
    run = to_sarif(report)["runs"][0]
    assert len(run["results"]) == 3
    assert run["properties"] == {"mcp-guard/omitted-results": 2}
    assert MAX_RESULTS == 25_000


def test_sarif_fingerprints_are_stable_and_distinct() -> None:
    def build() -> list[str]:
        findings = [
            Finding(
                rule_id="MCP004",
                severity=RULES["MCP004"].severity,
                category="Secrets",
                message="token",
                file="f.py",
                line=line,
                snippet=f"KEY{line} = 'value'",
            )
            for line in (1, 1, 2)
        ]
        results = to_sarif(ScanReport(target=".", findings=findings))["runs"][0]["results"]
        return [result["partialFingerprints"]["primaryLocationLineHash"] for result in results]

    first, second = build(), build()
    assert first == second, "the same findings always get the same fingerprints"
    assert len(set(first)) == 3, (
        "identical lines carrying several findings get distinct fingerprints"
    )


def test_sarif_uris_are_repository_relative_and_percent_encoded(
    tmp_path: Path, monkeypatch
) -> None:
    (tmp_path / "a b.json").write_text(
        '{"AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE"}', encoding="utf-8"
    )
    monkeypatch.chdir(tmp_path)
    [result] = to_sarif(scan(tmp_path))["runs"][0]["results"]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a%20b.json"


def test_sarif_turns_warnings_into_notifications(tmp_path: Path) -> None:
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    log = to_sarif(scan(tmp_path))
    [invocation] = log["runs"][0]["invocations"]
    [notification] = invocation["toolExecutionNotifications"]
    assert notification["level"] == "warning"
    assert "broken.json" in notification["message"]["text"]


@pytest.mark.skipif(
    not os.environ.get("SARIF_SCHEMA"),
    reason="set SARIF_SCHEMA=<path> to validate against the official schema",
)
def test_sarif_is_valid_against_the_official_schema(
    vulnerable: ScanReport, clean: ScanReport
) -> None:
    """Opt-in: needs ``jsonschema`` and a copy of sarif-2.1.0.json."""
    import jsonschema

    schema = json.loads(Path(os.environ["SARIF_SCHEMA"]).read_text(encoding="utf-8"))
    validator = jsonschema.validators.validator_for(schema)(schema)
    for report in (vulnerable, clean):
        validator.validate(json.loads(json.dumps(to_sarif(report))))


# --------------------------------------------------------------------------- dispatch


@pytest.mark.parametrize("fmt", ["json", "markdown", "sarif"])
def test_render_produces_the_requested_format(vulnerable: ScanReport, fmt: str) -> None:
    output = render(vulnerable, fmt)
    assert output.endswith("\n") and "\u256d" not in output, (
        "machine formats hold no terminal drawing"
    )
    if fmt == "sarif":
        assert json.loads(output)["version"] == "2.1.0"
    elif fmt == "json":
        assert json.loads(output)["findings"]
    else:
        assert output.startswith("# mcp-guard report")


def test_render_rejects_an_unknown_format(vulnerable: ScanReport) -> None:
    with pytest.raises(ValueError, match="unsupported output format"):
        render(vulnerable, "xml")


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_render_rules(fmt: str) -> None:
    output = render_rules(RULES.values(), fmt)
    if fmt == "json":
        rules = json.loads(output)
        assert [rule["id"] for rule in rules] == list(RULE_IDS)
        assert rules[3]["applies_to"] == ["config", "python", "javascript", "text"], (
            "MCP004 scans everything"
        )
    else:
        assert output == rules_markdown(list(RULES.values()))


def test_render_rules_rejects_an_unknown_format() -> None:
    with pytest.raises(ValueError, match="unsupported output format"):
        render_rules(RULES.values(), "sarif")
