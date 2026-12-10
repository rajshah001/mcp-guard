"""Shared paths and helpers for the test-suite.

Expectations name a line and a short ``needle``; the column is looked up in the
fixture text, so nothing is counted by hand.
"""

from __future__ import annotations

import inspect
import sys
from collections.abc import Callable
from pathlib import Path

from typer.testing import CliRunner

from mcp_guard.analysis import JsContext, PyContext, build_js, parse_python
from mcp_guard.config import ConfigContext, load_config

ROOT = Path(__file__).resolve().parent.parent
"""Repository root; every test runs with it as the working directory."""
EXAMPLES = ROOT / "examples"
VULNERABLE = EXAMPLES / "vulnerable"
CLEAN = EXAMPLES / "clean"

Finding = tuple[str, int, int, str]
"""``(rule id, line, column, message)`` of one detector draft."""


def config(text: str, fmt: str = "json") -> ConfigContext:
    """Parse ``text`` as a config file, ready for a config detector."""
    return load_config(Path(f"config.{fmt}"), f"config.{fmt}", text, fmt)


def python(source: str) -> PyContext:
    """Analyse ``source`` as a Python file."""
    return parse_python(Path("server.py"), "server.py", source)


def javascript(source: str) -> JsContext:
    """Analyse ``source`` as a TypeScript file."""
    return build_js(Path("server.ts"), "server.ts", source)


def findings(detector: Callable, context: object) -> list[Finding]:
    """``(rule, line, column, message)`` tuples of ``detector(context)``, sorted."""
    return sorted(
        (draft.rule_id, draft.line, draft.col, draft.message) for draft in detector(context)
    )


def located(found: list[Finding]) -> list[tuple[str, int, int]]:
    """Drop the messages: ``(rule, line, column)`` only."""
    return [(rule, line, column) for rule, line, column, _ in found]


def finding_at(text: str, rule: str, line: int, needle: str, message: str) -> Finding:
    """An expected finding.

    The column is where ``needle`` starts on the 1-based ``line`` of ``text``,
    so expectations are computed from the fixture instead of counted by hand.
    """
    return (rule, line, text.split("\n")[line - 1].index(needle) + 1, message)


def location_at(text: str, rule: str, line: int, needle: str) -> tuple[str, int, int]:
    """An expected location, ``(rule, line, column)``, for tests that ignore messages."""
    return finding_at(text, rule, line, needle, "")[:3]


def spots(detector: Callable, context: object) -> list[tuple[str, int]]:
    """``(rule, line)`` pairs ``detector`` reports on ``context``, sorted."""
    return sorted((draft.rule_id, draft.line) for draft in detector(context))


def on(rule: str, *line_numbers: int) -> list[tuple[str, int]]:
    """The expected ``spots`` of one ``rule`` on the given lines."""
    return sorted((rule, line) for line in line_numbers)


def lines(detector: Callable, context: object) -> list[int]:
    """Sorted line numbers ``detector`` reports on ``context``."""
    return sorted(draft.line for draft in detector(context))


def cli_runner() -> CliRunner:
    """A runner that keeps stderr apart from stdout, whichever click typer uses.

    Click 8.2 separates the two by default; earlier versions mix them unless
    asked not to, and then ``result.stderr`` raises.
    """
    if "mix_stderr" in inspect.signature(CliRunner).parameters:
        return CliRunner(mix_stderr=False)
    return CliRunner()


def console_script() -> Path:
    """The ``mcp-guard`` program that installing the package creates."""
    return Path(sys.executable).with_name(
        "mcp-guard.exe" if sys.platform == "win32" else "mcp-guard"
    )
