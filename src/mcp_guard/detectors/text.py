"""Raw-text detectors that run on every scanned file."""

from __future__ import annotations

from collections.abc import Iterator

from mcp_guard.detectors.base import Draft
from mcp_guard.detectors.secrets import (
    ZERO_WIDTH_NAMES,
    find_known_tokens,
    mask,
    zero_width_chars,
)

MCP004, MCP015 = "MCP004", "MCP015"


def known_tokens_in_text(text: str) -> Iterator[Draft]:
    """MCP004: known credential formats anywhere in the file, comments included.

    Running on the raw text (rather than on parsed values) gives the exact
    position of every occurrence and also catches commented-out secrets.
    """
    for line_number, line in enumerate(text.splitlines(), start=1):
        for hit in find_known_tokens(line):
            yield Draft(
                MCP004,
                f"Hardcoded {hit.label} ({mask(hit.text)})",
                line_number,
                _column(line, hit.start),
                hit.text,
            )


def zero_width_in_text(text: str) -> Iterator[Draft]:
    """MCP015: hidden zero-width/bidi control characters in a config file."""
    for line_number, line in enumerate(text.splitlines(), start=1):
        found = zero_width_chars(line)
        if found:
            names = ", ".join(ZERO_WIDTH_NAMES[ch] for ch in found)
            yield Draft(
                MCP015,
                f"Hidden {names} in text",
                line_number,
                _column(line, line.index(found[0])),
            )


def _column(line: str, index: int) -> int:
    """1-based UTF-16 column of character ``index`` in ``line``."""
    return len(line[:index].encode("utf-16-le")) // 2 + 1
