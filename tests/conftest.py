"""Every test runs from the repository root so that relative paths are stable."""

from __future__ import annotations

import pytest

from tests.helpers import ROOT


@pytest.fixture(autouse=True)
def working_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the repository root the working directory of the test."""
    monkeypatch.chdir(ROOT)


@pytest.fixture(autouse=True)
def terminal_width(monkeypatch: pytest.MonkeyPatch) -> None:
    """Take the developer's ``COLUMNS`` out of the picture.

    Without it every console has a known width: 160 columns for mcp-guard's
    output when it is not a terminal, and 80 for typer's help and error boxes.
    A test that needs another width sets ``COLUMNS`` itself.
    """
    monkeypatch.delenv("COLUMNS", raising=False)
