"""Repository hygiene: no tracked file carries what secret scanners look for.

Sources and tests assemble their tokens at run time and the README shows only
prefixes. ``examples/vulnerable`` needs whole tokens, so it uses formats the
common scanners leave alone. The first search is deliberately broader than any
scanner: it flags the best-known token families by their bare prefix, redacted
or not.
"""

from __future__ import annotations

import re
import shutil
import subprocess

import pytest

from mcp_guard.detectors.secrets import find_known_tokens
from tests.helpers import KNOWN_TOKENS, ROOT

FLAGGED = re.compile("sk-ant" + "-|AI" + "za|gh" + "p_|gh" + "o_|github" + "_pat_|AKIA[0-9A-Z]{16}")
"""The prefixes to search every tracked file for."""

needs_git = pytest.mark.skipif(
    shutil.which("git") is None or not (ROOT / ".git").exists(),
    reason="only a git checkout knows which files are tracked",
)


def tracked_text() -> list[tuple[str, str]]:
    """``(path, text)`` of every tracked text file, as ``git grep -I`` reads them."""
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    files = []
    for name in filter(None, listed.split("\0")):
        try:
            files.append((name, (ROOT / name).read_text(encoding="utf-8")))
        except (OSError, UnicodeDecodeError):  # deleted in the working tree, or binary
            continue
    return files


def test_the_search_flags_an_assembled_token_of_every_family_it_names() -> None:
    """The pattern is spelled in pieces as well, so make sure the pieces add up."""
    assert {label for token, label in KNOWN_TOKENS if FLAGGED.search(token)} == {
        "AWS access key ID",
        "GitHub token",
        "GitHub fine-grained token",
        "OpenAI/Anthropic API key",
        "Google API key",
    }


@needs_git
def test_no_tracked_file_contains_a_flagged_token_prefix() -> None:
    hits = [
        f"{name}:{number}: {line.strip()}"
        for name, text in tracked_text()
        for number, line in enumerate(text.splitlines(), start=1)
        if FLAGGED.search(line)
    ]
    assert hits == []


@needs_git
def test_the_tool_finds_no_known_token_in_its_own_sources_and_tests() -> None:
    """Its own MCP004 rule over ``src/`` and ``tests/`` comes back empty."""
    found = [
        f"{name}: {hit.label}"
        for name, text in tracked_text()
        if name.startswith(("src/", "tests/"))
        for hit in find_known_tokens(text)
    ]
    assert found == []
