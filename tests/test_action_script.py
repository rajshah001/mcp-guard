"""The shell steps of the composite action, run the way GitHub runs them.

GitHub executes a ``shell: bash`` step as ``bash --noprofile --norc -eo pipefail``,
so every script here runs under exactly those options: with ``-e``, one command
returning non-zero can end the step early.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

from mcp_guard.config import parse_config
from tests.helpers import CLEAN, ROOT, VULNERABLE

BASH = shutil.which("bash")

pytestmark = pytest.mark.skipif(BASH is None, reason="the action's steps need bash")

SCAN_STEP = "Scan"
ENFORCE_STEP = "Fail the job on findings"


def action_steps() -> dict[str, str]:
    """The ``run:`` script of every step of ``action.yml``, by step name."""
    action = parse_config((ROOT / "action.yml").read_text(encoding="utf-8"), "yaml")
    return {step["name"]: step["run"] for step in action["runs"]["steps"] if "run" in step}


@pytest.fixture
def guard(tmp_path: Path) -> str:
    """An ``mcp-guard`` executable, standing in for the venv the action installs."""
    script = tmp_path / "bin" / "mcp-guard"
    script.parent.mkdir()
    script.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m mcp_guard "$@"\n', encoding="utf-8")
    script.chmod(0o755)
    return str(script)


def run_step(tmp_path: Path, name: str, env: Mapping[str, str]) -> tuple[int, str, str]:
    """Run step ``name`` the way GitHub does; return exit code, ``$GITHUB_OUTPUT`` and stderr."""
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    script, output = work / "step.sh", work / "github_output.txt"
    script.write_text(action_steps()[name], encoding="utf-8")
    completed = subprocess.run(
        [BASH, "--noprofile", "--norc", "-eo", "pipefail", str(script)],
        cwd=work,
        env={**os.environ, **env, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        check=False,
    )
    return (
        completed.returncode,
        completed.stderr,
        (output.read_text(encoding="utf-8") if output.exists() else ""),
    )


def scan_inputs(guard: str, path: Path, **changes: str) -> dict[str, str]:
    """The environment GitHub gives the scan step for ``path``, with inputs overridden."""
    inputs = {
        "MCP_GUARD": guard,
        "SCAN_PATH": str(path),
        "FAIL_ON": "high",
        "RULES": "",
        "IGNORE_RULES": "",
        "EXCLUDE": "",
        "SARIF_FILE": "mcp-guard.sarif",
    }
    return {**inputs, **changes}


def sarif(tmp_path: Path) -> dict:
    """The report the scan step wrote."""
    return json.loads((tmp_path / "work" / "mcp-guard.sarif").read_text(encoding="utf-8"))


def results(tmp_path: Path) -> list[dict]:
    return sarif(tmp_path)["runs"][0]["results"]


def scanned_files(tmp_path: Path) -> set[str]:
    """Base names of the files the report points at."""
    return {
        Path(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]).name
        for r in results(tmp_path)
    }


# --------------------------------------------------------------------------- scan step


def test_a_clean_project_scans_to_an_empty_sarif_report(tmp_path: Path, guard: str) -> None:
    code, stderr, output = run_step(tmp_path, SCAN_STEP, scan_inputs(guard, CLEAN))
    assert (code, output) == (0, "exit-code=0\n")
    assert (stderr, results(tmp_path)) == ("", [])


def test_a_vulnerable_project_is_reported_without_failing_the_step(
    tmp_path: Path, guard: str
) -> None:
    """The step records the verdict; the last step turns it into a job failure."""
    code, stderr, output = run_step(tmp_path, SCAN_STEP, scan_inputs(guard, VULNERABLE))
    assert (code, stderr, output) == (0, "", "exit-code=1\n")
    assert results(tmp_path), "the report still lists every finding"


def test_empty_optional_inputs_are_simply_not_passed(tmp_path: Path, guard: str) -> None:
    """Under ``-e``, a skipped ``[ -n "$RULES" ] && ...`` line must not end the step."""
    _, stderr, output = run_step(tmp_path, SCAN_STEP, scan_inputs(guard, VULNERABLE))
    assert (stderr, output) == ("", "exit-code=1\n")
    assert len(results(tmp_path)) == 37


def test_invalid_input_is_recorded_as_exit_code_2(tmp_path: Path, guard: str) -> None:
    code, stderr, output = run_step(tmp_path, SCAN_STEP, scan_inputs(guard, tmp_path / "missing"))
    assert (code, output) == (0, "exit-code=2\n")
    assert "does not exist" in stderr


def test_the_rules_input_selects_what_is_reported(tmp_path: Path, guard: str) -> None:
    _, _, output = run_step(tmp_path, SCAN_STEP, scan_inputs(guard, VULNERABLE, RULES="MCP004"))
    assert output == "exit-code=1\n"
    assert {result["ruleId"] for result in results(tmp_path)} == {"MCP004"}


def test_the_ignore_rules_input_disables_rules(tmp_path: Path, guard: str) -> None:
    _, _, output = run_step(
        tmp_path, SCAN_STEP, scan_inputs(guard, VULNERABLE, IGNORE_RULES="MCP004,MCP005")
    )
    assert output == "exit-code=1\n"
    assert {result["ruleId"] for result in results(tmp_path)}.isdisjoint({"MCP004", "MCP005"})


def test_the_exclude_input_skips_matching_files(tmp_path: Path, guard: str) -> None:
    _, _, output = run_step(
        tmp_path, SCAN_STEP, scan_inputs(guard, VULNERABLE, EXCLUDE="server.py server.ts")
    )
    assert output == "exit-code=1\n"
    assert scanned_files(tmp_path) == {"mcp.json"}


def test_the_fail_on_input_sets_the_threshold(tmp_path: Path, guard: str) -> None:
    _, _, output = run_step(tmp_path, SCAN_STEP, scan_inputs(guard, VULNERABLE, FAIL_ON="none"))
    assert output == "exit-code=0\n"
    assert scanned_files(tmp_path) == {"mcp.json", "server.py", "server.ts"}, (
        "findings are still reported at --fail-on none"
    )


# --------------------------------------------------------------------------- enforcing the verdict


@pytest.mark.parametrize(
    ("exit_code", "expected"), [("0", 0), ("1", 1), ("2", 2)], ids=["clean", "findings", "invalid"]
)
def test_the_last_step_fails_the_job_with_the_exit_code_of_the_scan(
    tmp_path: Path, exit_code: str, expected: int
) -> None:
    code, _, _ = run_step(tmp_path, ENFORCE_STEP, {"EXIT_CODE": exit_code})
    assert code == expected
