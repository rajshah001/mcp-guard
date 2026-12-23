"""The README describes the tool as it is: each claim is checked against the code."""

from __future__ import annotations

import os
import re
import subprocess
import tomllib

from mcp_guard.cli import app
from mcp_guard.config import parse_config
from mcp_guard.detectors import rule_coverage
from mcp_guard.detectors.secrets import TOKEN_PATTERNS
from mcp_guard.models import INFORMATION_URI
from mcp_guard.output.sarif import to_sarif
from mcp_guard.rules import RULES
from mcp_guard.scan import scan
from mcp_guard.scan.discovery import IGNORED_DIRECTORIES, SCANNABLE_SUFFIXES
from tests.helpers import CLEAN, KNOWN_TOKENS, ROOT, VULNERABLE, cli_runner, console_script

README = (ROOT / "README.md").read_text(encoding="utf-8")

DEMO_COMMAND = ["scan", "examples/vulnerable", "--rules", "MCP004,MCP013"]
"""The command whose real output the README shows."""

WHERE = {"config": "Config", "python": "Python", "javascript": "JS/TS", "text": "Text"}
"""How the README names the places a rule looks at."""

COLOUR = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
FLAG = re.compile(r"(?<![\w-])--?[a-z][a-z-]*")


def section(heading: str) -> str:
    """The text under ``heading`` (given with its hashes), up to the next heading."""
    start = README.index(f"\n{heading}\n") + len(heading) + 2
    level = len(heading) - len(heading.lstrip("#"))
    following = re.search(rf"^#{{1,{level}}} ", README[start:], re.MULTILINE)
    return README[start : start + following.start()] if following else README[start:]


def cell(text: str) -> str:
    """``text`` as a GitHub table cell."""
    return " ".join(text.split()).replace("|", "\\|")


def rule_row(rule) -> str:
    """The README row of one rule."""
    where = ", ".join(WHERE[place] for place in rule_coverage(rule.id))
    return (
        f'| <a id="{rule.id.lower()}"></a>**{rule.id}** | {rule.severity.value.upper()} '
        f"| {where} | {cell(rule.description)} | {cell(rule.remediation)} |"
    )


def fenced(language: str, marker: str) -> str:
    """The fenced ``language`` block that contains ``marker``."""
    for block in re.findall(rf"```{language}\n(.*?)```", README, re.DOTALL):
        if marker in block:
            return block
    raise AssertionError(f"no {language} block containing {marker!r}")


def cli_flags() -> set[str]:
    """Every flag the CLI documents in its help text."""
    runner = cli_runner()
    help_text = "".join(
        COLOUR.sub("", runner.invoke(app, args).stdout)
        for args in (["--help"], ["scan", "--help"], ["rules", "--help"])
    )
    return set(FLAG.findall(help_text))


# --------------------------------------------------------------------------- rules


def test_every_rule_has_a_row_with_its_severity_coverage_description_and_fix() -> None:
    lines = README.splitlines()
    for rule in RULES.values():
        assert rule_row(rule) in lines, f"{rule.id} is missing or out of date"
    rows = re.findall(r'^\| <a id="mcp\d{3}"></a>', README, re.MULTILINE)
    assert len(rows) == len(RULES), "a rule is listed twice, or the catalog has shrunk"


def test_rules_are_grouped_by_category_in_catalog_order() -> None:
    categories = list(dict.fromkeys(rule.category for rule in RULES.values()))
    assert re.findall(r"^### (.+)$", section("## Rules"), re.MULTILINE) == categories
    for category in categories:
        rows = re.findall(r'^\| <a id="(mcp\d{3})"></a>', section(f"### {category}"), re.M)
        assert [row.upper() for row in rows] == [
            rule.id for rule in RULES.values() if rule.category == category
        ]


def test_sarif_help_links_land_on_the_rule_rows() -> None:
    """Code Scanning shows a rule's help link; it must open the README at that rule."""
    rules = to_sarif(scan(VULNERABLE))["runs"][0]["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == list(RULES)
    for rule in rules:
        anchor = rule["id"].lower()
        assert rule["helpUri"] == f"{INFORMATION_URI}/blob/main/README.md#{anchor}"
        assert f'<a id="{anchor}"></a>' in README


def test_the_headline_counts_match_the_catalog() -> None:
    categories = {rule.category for rule in RULES.values()}
    assert f"**{len(RULES)} rules in {len(categories)} categories**" in README
    assert f"rules-{len(RULES)}-blue" in README, "the badge counts the rules too"


def test_every_token_format_in_the_readme_is_one_the_rule_reports() -> None:
    """The list shows prefixes, never a whole token; each has to start a token MCP004 reports."""
    listed = re.findall(
        r"^- \*\*(.+?)\*\* (.+?)(?: — .*)?$", section("#### Known token formats"), re.M
    )
    assert [label for label, _ in listed] == [label for label, _ in TOKEN_PATTERNS]
    for label, example in listed:
        shown = "".join(re.findall(r"`([^`]+)`", example))
        assert "…" in shown, f"{label}: the README must not print a whole token"
        assert any(
            token.startswith(shown.split("…")[0]) for token, kind in KNOWN_TOKENS if kind == label
        ), f"{label}: {shown} does not start a token the rule reports"


# --------------------------------------------------------------------------- demo


def test_the_demo_is_the_real_output_of_the_command_shown() -> None:
    block = fenced("console", "$ mcp-guard scan examples/vulnerable").rstrip("\n").split("\n")
    assert block[0] == "$ " + " ".join(["mcp-guard", *DEMO_COMMAND])
    environment = {
        key: value for key, value in os.environ.items() if key not in ("COLUMNS", "FORCE_COLOR")
    }
    completed = subprocess.run(
        [str(console_script()), *DEMO_COMMAND],
        cwd=ROOT,
        env={**environment, "COLUMNS": "80"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert (completed.returncode, completed.stderr) == (1, "")
    assert COLOUR.search(completed.stdout) is None, "the demo is captured without colour"
    assert block[1:] == [line.rstrip() for line in completed.stdout.rstrip("\n").split("\n")]


# --------------------------------------------------------------------------- what gets scanned


def test_the_scanned_file_types_and_skipped_directories_match_discovery() -> None:
    text = section("## What gets scanned")
    for suffix in sorted(SCANNABLE_SUFFIXES):
        assert f"`{suffix}`" in text, suffix
    for name in sorted(IGNORED_DIRECTORIES):
        assert f"`{name}`" in text, name


# --------------------------------------------------------------------------- GitHub Action


def test_every_action_input_is_documented_with_its_default_and_description() -> None:
    action = parse_config((ROOT / "action.yml").read_text(encoding="utf-8"), "yaml")
    lines = section("### GitHub Action").splitlines()
    for name, spec in action["inputs"].items():
        default = "`(empty)`" if spec["default"] == "" else f"`{spec['default']}`"
        row = f"| `{name}` | {default} | {cell(spec['description'])} |"
        assert row in lines, f"input {name} is missing or out of date"
    output = action["outputs"]["exit-code"]
    assert f"| `exit-code` | {cell(output['description'])} |" in lines


def test_the_workflow_snippet_uploads_sarif_with_the_permission_it_needs() -> None:
    workflow = parse_config(fenced("yaml", "uses: rajshah001/mcp-guard@"), "yaml")
    permissions = workflow["permissions"]
    assert (permissions["contents"], permissions["security-events"]) == ("read", "write")
    assert workflow["jobs"]["scan"]["steps"][-1]["uses"].startswith("rajshah001/mcp-guard@")


def test_the_workflow_snippet_uses_the_same_official_actions_as_the_ci_workflow() -> None:
    """Bumping one of them is then a deliberate change made in both places."""
    ci = parse_config((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"), "yaml")
    in_ci = {step["uses"] for job in ci["jobs"].values() for step in job["steps"] if "uses" in step}
    used = set(
        re.findall(r"uses: (actions/[\w-]+@v\d+)", fenced("yaml", "uses: rajshah001/mcp-guard@"))
    )
    assert used and used <= in_ci


# --------------------------------------------------------------------------- command line


def test_the_command_reference_documents_every_flag_and_invents_none() -> None:
    documented = set(FLAG.findall(section("## Command reference")))
    assert documented == cli_flags(), documented ^ cli_flags()


def test_exit_codes_are_documented() -> None:
    rows = re.findall(r"^\| `(\d)` \| (.+?) \|$", section("### Exit codes"), re.MULTILINE)
    assert [code for code, _ in rows] == ["0", "1", "2"]
    assert "threshold" in rows[0][1] and "threshold" in rows[1][1]
    assert "Invalid" in rows[2][1]


# --------------------------------------------------------------------------- the rest


def test_badges_point_at_this_repository() -> None:
    badge = f"{INFORMATION_URI}/actions/workflows/ci.yml/badge.svg"
    assert f"[![CI]({badge})]({INFORMATION_URI}/actions/workflows/ci.yml)" in README


def test_the_readme_names_the_real_dependencies_and_python_version() -> None:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)["project"]
    for dependency in project["dependencies"]:
        assert re.split(r"[<>=!~\[ ]", dependency)[0] in README, dependency
    assert project["requires-python"].lstrip(">=") in README


def test_the_roadmap_plans_suppression_a_baseline_and_the_aws_dashboard() -> None:
    roadmap = section("## Roadmap")
    assert "Amplify" in roadmap and "Bedrock" in roadmap
    assert "suppression" in roadmap.lower() and "baseline" in roadmap.lower()


def test_the_examples_are_described_as_they_are() -> None:
    development = section("## Development")
    vulnerable = len(scan(VULNERABLE).findings)
    assert f"vulnerable/ ({vulnerable} findings)" in development
    assert f"clean/ ({len(scan(CLEAN).findings)} findings)" in development
    assert "at least one finding for every rule" in development
    assert {finding.rule_id for finding in scan(VULNERABLE).findings} == set(RULES)
