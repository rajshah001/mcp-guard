"""Every test runs from the repository root so that relative paths are stable."""

from __future__ import annotations

import pytest

from tests.helpers import ROOT


@pytest.fixture(autouse=True)
def working_directory(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the repository root the working directory of the test."""
    monkeypatch.chdir(ROOT)
