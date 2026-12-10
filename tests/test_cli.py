"""The command-line interface: commands, flags, exit codes and output streams."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from mcp_guard import __version__
from mcp_guard.cli import app
from mcp_guard.models import FailOn
from mcp_guard.rules import RULE_IDS
from mcp_guard.scan import scan
from tests.helpers import CLEAN, ROOT, VULNERABLE

BOX = "\u256d"
"""Top-left corner of a Rich panel: machine-readable output must never contain it."""
BORDER = "\u256d\u256e\u2570\u256f\u2500\u2502"
"""Corners and edges of typer's error panels: ╭ ╮ ╰ ╯ ─ and │.

The bar matters: on an 80-column console the panel wraps the message and each
continued line starts and ends with one.
"""
COLOUR = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
"""Terminal colour codes. Typer adds them wherever ``GITHUB_ACTIONS`` is set."""


def shown(text: str) -> str:
    """``text`` as it reads on screen, without colour codes."""
    return COLOUR.sub("", text)


def unpanel(text: str) -> str:
    """Error text without its panel border and colours, as one logical line."""
    return " ".join(
        "".join(character for character in shown(text) if character not in BORDER).split()
    )


USAGE_ERRORS = [
    (["scan", "examples/vulnerable", "--rules", "MCP999"], "unknown rule 'MCP999'"),
    (["scan", "examples/vulnerable", "--ignore-rules", "nope"], "unknown rule 'nope'"),
    (["scan", "examples/vulnerable", "--rules", ""], "expected at least one rule id"),
    (["scan", "examples/vulnerable", "--rules", "MCP001", "--ignore-rules", "MCP002"], "not both"),
    (["scan", "no/such/path"], "path 'no/such/path' does not exist"),
    (["scan", ""], "a path is required; an empty one would mean the whole working directory"),
    (["scan", " "], "a path is required"),
    (["scan", "examples/clean", "--output", ""], "a file path is required"),
    (["scan", "examples/clean", "--format", "xml"], "is not one of"),
    (["scan", "examples/clean", "--fail-on", "urgent"], "is not one of"),
    (["rules", "--format", "sarif"], "SARIF is a scan report format"),
]


@pytest.fixture
def cli() -> CliRunner:
    return CliRunner()


# --------------------------------------------------------------------------- scan: exit codes


def test_clean_example_passes_at_the_strictest_threshold(cli: CliRunner) -> None:
    result = cli.invoke(app, ["scan", "examples/clean", "--fail-on", "low"])
    assert result.exit_code == 0
    assert "2 file(s) scanned" in result.stdout
    assert "No findings." in result.stdout and "PASS" in result.stdout
    assert result.stderr == ""


def test_vulnerable_example_fails_with_the_default_threshold(cli: CliRunner) -> None:
    result = cli.invoke(app, ["scan", "examples/vulnerable"])
    assert result.exit_code == 1
    failing = sum(
        finding.severity.rank >= FailOn.HIGH.rank for finding in scan(VULNERABLE).findings
    )
    assert f"FAIL  {failing} finding(s) at or above high (exit code 1)" in result.stdout


@pytest.mark.parametrize("threshold", list(FailOn))
def test_clean_example_exits_zero_at_every_threshold(cli: CliRunner, threshold: FailOn) -> None:
    result = cli.invoke(app, ["scan", "examples/clean", "--fail-on", threshold.value])
    assert result.exit_code == 0


@pytest.mark.parametrize("threshold", list(FailOn))
def test_vulnerable_example_exits_one_at_every_threshold_but_none(
    cli: CliRunner, threshold: FailOn
) -> None:
    result = cli.invoke(app, ["scan", "examples/vulnerable", "--fail-on", threshold.value])
    assert result.exit_code == int(threshold is not FailOn.NONE)


@pytest.mark.parametrize(
    ("threshold", "expected"),
    [("critical", 0), ("high", 0), ("medium", 0), ("low", 1), ("none", 0)],
)
def test_fail_on_compares_against_the_highest_severity_found(
    cli: CliRunner, threshold: str, expected: int
) -> None:
    """Only MCP009 is enabled, so the scan holds nothing above LOW."""
    result = cli.invoke(
        app, ["scan", "examples/vulnerable", "--rules", "MCP009", "--fail-on", threshold]
    )
    assert result.exit_code == expected


# --------------------------------------------------------------- scan: formats and files


@pytest.mark.parametrize("flag", ["--format", "-f"])
@pytest.mark.parametrize("fmt", ["json", "markdown", "sarif"])
def test_machine_formats_keep_stdout_clean(cli: CliRunner, flag: str, fmt: str) -> None:
    result = cli.invoke(app, ["scan", "examples/vulnerable", flag, fmt])
    assert result.exit_code == 1, "the threshold applies whatever the format"
    assert BOX not in result.stdout and result.stderr == ""
    assert result.stdout.endswith("\n")
    if fmt == "json":
        assert json.loads(result.stdout)["summary"]["total"] == len(scan(VULNERABLE).findings)
    elif fmt == "sarif":
        assert json.loads(result.stdout)["version"] == "2.1.0"
    else:
        assert result.stdout.startswith("# mcp-guard report")


def test_the_default_format_is_the_terminal_table(cli: CliRunner) -> None:
    result = cli.invoke(app, ["scan", "examples/vulnerable"])
    assert BOX in result.stdout
    for column in ("File", "Line", "Rule", "Severity", "Message", "Remediation"):
        assert column in result.stdout


@pytest.mark.parametrize("flag", ["--output", "-o"])
def test_output_writes_the_report_and_keeps_a_readable_summary_on_stdout(
    cli: CliRunner, tmp_path: Path, flag: str
) -> None:
    destination = tmp_path / "reports" / "nested" / "scan.json"  # the folders do not exist yet
    direct = cli.invoke(app, ["scan", "examples/vulnerable", "--format", "json"])
    result = cli.invoke(
        app, ["scan", "examples/vulnerable", "--format", "json", flag, str(destination)]
    )
    assert result.exit_code == 1
    # The two reports were generated moments apart: only the timestamp may differ.
    written = json.loads(destination.read_text(encoding="utf-8"))
    printed = json.loads(direct.stdout)
    assert written.pop("generated_at") and printed.pop("generated_at")
    assert written == printed
    assert BOX in result.stdout and "FAIL" in result.stdout
    # Long paths wrap in the 160-column report, so compare on the unwrapped line.
    assert f"JSON report written to {destination}" in " ".join(result.stdout.split())


def test_output_in_terminal_format_writes_the_table_and_prints_a_one_line_summary(
    cli: CliRunner, tmp_path: Path
) -> None:
    destination = tmp_path / "report.txt"
    result = cli.invoke(
        app, ["scan", "examples/clean", "--format", "terminal", "--output", str(destination)]
    )
    assert result.exit_code == 0
    assert BOX not in result.stdout and BOX in destination.read_text(encoding="utf-8")
    assert "2 file(s) scanned, 0 finding(s)." in " ".join(result.stdout.split())
    assert f"Report written to {destination}" in " ".join(result.stdout.split())


def test_output_to_a_directory_is_a_usage_error(cli: CliRunner, tmp_path: Path) -> None:
    (tmp_path / "already").mkdir()
    result = cli.invoke(app, ["scan", "examples/clean", "--output", str(tmp_path / "already")])
    assert result.exit_code == 2
    assert "cannot write the report" in result.stderr
    assert result.stdout == ""


# --------------------------------------------------------------- scan: selecting rules and files


def test_rules_option_runs_only_the_listed_rules(cli: CliRunner) -> None:
    result = cli.invoke(
        app, ["scan", "examples/vulnerable", "--format", "json", "--rules", "mcp004, MCP006"]
    )
    report = json.loads(result.stdout)
    assert report["rules"] == ["MCP004", "MCP006"]
    assert sorted({finding["rule_id"] for finding in report["findings"]}) == ["MCP004", "MCP006"]


def test_ignore_rules_disables_the_listed_rules(cli: CliRunner) -> None:
    every_rule = ",".join(RULE_IDS)
    result = cli.invoke(
        app, ["scan", "examples/vulnerable", "--format", "json", "--ignore-rules", every_rule]
    )
    report = json.loads(result.stdout)
    assert (report["rules"], report["findings"], result.exit_code) == ([], [], 0)

    result = cli.invoke(
        app,
        [
            "scan",
            "examples/vulnerable",
            "--format",
            "json",
            "--ignore-rules",
            "MCP004,MCP005,MCP006",
        ],
    )
    report = json.loads(result.stdout)
    assert {finding["rule_id"] for finding in report["findings"]}.isdisjoint(
        {"MCP004", "MCP005", "MCP006"}
    )
    assert result.exit_code == 1, "the other rules still fail the scan"


def test_exclude_skips_matching_paths(cli: CliRunner) -> None:
    result = cli.invoke(
        app,
        [
            "scan",
            "examples/vulnerable",
            "--format",
            "json",
            "--exclude",
            "server.*",
            "-e",
            "nothing.md",
        ],
    )
    report = json.loads(result.stdout)
    assert [record["path"] for record in report["files"]] == ["mcp.json"]
    assert all(finding["file"] == "mcp.json" for finding in report["findings"])


def test_scan_accepts_a_single_file_and_an_absolute_path(cli: CliRunner) -> None:
    result = cli.invoke(app, ["scan", str(CLEAN / "mcp.json"), "--format", "json"])
    report = json.loads(result.stdout)
    assert (report["target"], report["files_scanned"], result.exit_code) == (
        str(CLEAN / "mcp.json"),
        1,
        0,
    )


@pytest.mark.parametrize(("args", "message"), USAGE_ERRORS)
def test_usage_errors_exit_with_code_2_on_stderr(
    cli: CliRunner, args: list[str], message: str
) -> None:
    result = cli.invoke(app, args)
    assert result.exit_code == 2
    assert message in unpanel(result.stderr)
    assert result.stdout == "", "nothing is printed on stdout for a bad invocation"


# --------------------------------------------------------------------------- rules command


def test_rules_command_lists_every_rule_with_severity_and_description(cli: CliRunner) -> None:
    result = cli.invoke(app, ["rules"])
    assert result.exit_code == 0
    for rule_id in RULE_IDS:
        assert rule_id in result.stdout
    for word in (
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
        "Permissions",
        "Tool poisoning",
        "Wildcard or unrestricted",
    ):
        assert word in result.stdout


@pytest.mark.parametrize("fmt", ["json", "markdown"])
def test_rules_command_in_machine_formats(cli: CliRunner, fmt: str) -> None:
    result = cli.invoke(app, ["rules", "--format", fmt])
    assert result.exit_code == 0 and BOX not in result.stdout
    if fmt == "json":
        rules = json.loads(result.stdout)
        assert [rule["id"] for rule in rules] == list(RULE_IDS)
        assert rules[3]["severity"] == "critical" and rules[3]["applies_to"] == [
            "config",
            "python",
            "javascript",
            "text",
        ]
    else:
        assert result.stdout.startswith("| Rule | Severity | Category | Detects | Scans |")
        assert result.stdout.count("\n| `MCP") == len(RULE_IDS)


# --------------------------------------------------------------------------- help and version


def test_version_option(cli: CliRunner) -> None:
    result = cli.invoke(app, ["--version"])
    assert (result.exit_code, result.stdout) == (0, f"mcp-guard {__version__}\n")


def test_scan_with_no_arguments_shows_help_and_is_a_usage_error(cli: CliRunner) -> None:
    """A missing path must not fall back to the working directory."""
    result = cli.invoke(app, ["scan"])
    assert result.exit_code == 2
    assert "Usage:" in result.stderr


@pytest.mark.parametrize(
    "args", [["--help"], ["-h"], ["scan", "--help"], ["scan", "-h"], ["rules", "-h"]]
)
def test_help_options_exit_zero_and_show_the_usage(cli: CliRunner, args: list[str]) -> None:
    result = cli.invoke(app, args)
    assert result.exit_code == 0
    assert "Usage:" in result.stdout


def test_bare_command_shows_help(cli: CliRunner) -> None:
    result = cli.invoke(app, [])
    assert "Usage:" in result.stdout
    assert "scan" in result.stdout and "rules" in result.stdout


def test_scan_help_documents_every_flag(cli: CliRunner) -> None:
    stdout = shown(cli.invoke(app, ["scan", "--help"]).stdout)
    for flag in ("--format", "--output", "--fail-on", "--exclude", "--rules", "--ignore-rules"):
        assert flag in stdout
    for choice in (
        "terminal",
        "json",
        "markdown",
        "sarif",
        "critical",
        "high",
        "medium",
        "low",
        "none",
    ):
        assert choice in stdout


# --------------------------------------------------------------------------- the real process


def run_process(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "mcp_guard", *args],
        capture_output=True,
        text=True,
        cwd=ROOT,
        check=False,
    )


def test_exit_codes_survive_a_real_process() -> None:
    assert run_process("scan", "examples/clean", "--fail-on", "low").returncode == 0
    assert run_process("scan", "examples/vulnerable").returncode == 1
    assert run_process("scan", "examples/vulnerable", "--fail-on", "none").returncode == 0
    assert run_process("scan", "missing-directory").returncode == 2


def test_module_entry_point_prints_the_version() -> None:
    completed = run_process("--version")
    assert (completed.returncode, completed.stdout) == (0, f"mcp-guard {__version__}\n")


def test_console_script_is_installed_by_the_package() -> None:
    script = Path(sys.executable).with_name("mcp-guard.exe" if os.name == "nt" else "mcp-guard")
    assert script.exists(), "the mcp-guard console script is created by `pip install -e .`"
    completed = subprocess.run(
        [str(script), "--version"], capture_output=True, text=True, check=False
    )
    assert (completed.returncode, completed.stdout) == (0, f"mcp-guard {__version__}\n")
