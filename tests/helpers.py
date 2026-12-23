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

ALNUM = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
"""Body of the fake GitHub tokens: the 36 letters and digits the format asks for."""

GITHUB_TOKEN = "gh" + "p_" + ALNUM
AWS_KEY = "AK" + "IAIOSFODNN7EXAMPLE"
ANTHROPIC_KEY = "sk-ant" + "-api03-Ab3dEf7hIj9kLmN2pQ5rS8tUv1wXyZ"
STRIPE_KEY = "sk" + "_live_51H8xGhostExampleKey00000000"

KNOWN_TOKENS: tuple[tuple[str, str], ...] = (
    (AWS_KEY, "AWS access key ID"),
    (GITHUB_TOKEN, "GitHub token"),
    ("gh" + "o_" + ALNUM, "GitHub token"),
    ("gh" + "u_" + ALNUM, "GitHub token"),
    ("github" + "_pat_" + "11ABCDEFG0aBCdefGHI12JKLMNOP", "GitHub fine-grained token"),
    ("xox" + "b-123456789012-abcdefghijklmnop", "Slack token"),
    ("xapp" + "-1-ABCDEFGH-1234567890123-abcdefghijklmnop", "Slack app token"),
    (
        "https://hooks.slack.com/services/T0ABCDEFGH/" + "B0ABCDEFGH/ABCDEFGH1234567890",
        "Slack webhook URL",
    ),
    (STRIPE_KEY, "Stripe API key"),
    ("pk" + "_test_51H8xGhostExampleKey00000000", "Stripe API key"),
    ("sk-proj-" + "Ab3dEf7hIj9kLmN2pQ5rS8tUv1wXyZ", "OpenAI/Anthropic API key"),
    (ANTHROPIC_KEY, "OpenAI/Anthropic API key"),
    ("AI" + "zaSyA1234567890abcdefghijklmnopqrstuv", "Google API key"),
    ("glpat" + "-abcdefghijklmnopqrst", "GitLab personal access token"),
    ("npm" + "_0123456789abcdefghijklmnopqrstuvwxyz", "npm access token"),
    ("hf" + "_0123456789abcdefghijklmnopqrst", "Hugging Face token"),
    ("-----BEGIN RSA " + "PRIVATE KEY-----", "private key block"),
    ("-----BEGIN " + "PRIVATE KEY-----", "private key block"),
    ("-----BEGIN OPENSSH " + "PRIVATE KEY-----", "private key block"),
)
"""One invented token per known format: ``(token, label)`` in catalog order.

Each token is written in pieces joined with ``+``, so that no whole token is in
this source. Adjacent literals would not do: ``ruff format`` merges them back
into one. Assembled at run time, they are what the tests feed to the detector.
"""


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
