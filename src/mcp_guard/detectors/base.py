"""Detector protocol shared by every analysis layer."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

Detector = Callable[[Any], Iterable["Draft"]]
"""A detector takes an analysis context and yields :class:`Draft` findings."""


@dataclass(frozen=True)
class Draft:
    """A detection before the scanner attaches rule metadata and redaction."""

    rule_id: str
    message: str
    line: int
    """1-based line number; ``0`` when unknown."""
    col: int = 0
    """1-based column; ``0`` when unknown."""
    secret: str | None = None
    """Literal to redact from source snippets (never from messages: those use :func:`mask`)."""
