"""Locate parsed config values back in the source text.

Parsers such as ``json`` and ``tomllib`` do not report positions. :func:`locate`
re-finds a value by walking its key path line by line (each nested key is
searched from the line of its parent, each list element is counted inside its
sequence), then pinpoints the value itself. It is a heuristic, but it is right
for the nested mappings that make up every MCP config format.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from functools import lru_cache

Segment = str | int
_KEY_TAIL = {"json": r"[:=]", "yaml": r"[:=]", "toml": r"[:=.\]]"}
_MAX_VALUE_LOOKAHEAD = 8


def locate(
    text: str,
    path: Sequence[Segment],
    value: object = None,
    *,
    fmt: str = "json",
) -> tuple[int, int]:
    """Return the 1-based ``(line, column)`` of ``value`` at ``path`` inside ``text``.

    ``column`` counts UTF-16 code units, which is what SARIF expects. Both values
    are ``0`` only when ``text`` has no lines at all.
    """
    lines = text.splitlines()
    if not lines:
        return 0, 0
    cursor, column = 0, 0
    for segment in path:
        if isinstance(segment, str):
            found = _find_key(lines, cursor, segment, fmt)
            if found is None:
                break
            cursor, column = found
        else:
            found = _find_element(lines, cursor, column, segment)
            if found is None:
                continue
            cursor, column = found
    for index in range(cursor, min(len(lines), cursor + _MAX_VALUE_LOOKAHEAD)):
        # On the located line the value can only sit at or after the position we
        # already have; later lines are searched from their start.
        found = _find_value(lines[index], value, max(column - 1, 0) if index == cursor else 0)
        if found != -1:
            return index + 1, found + 1
    return cursor + 1, column + 1


@lru_cache(maxsize=512)
def _key_pattern(key: str, fmt: str) -> re.Pattern[str]:
    # Optional quotes with a backreference, so `"url"`/`url`/`'url'` match but not
    # `base_url`; the lookahead requires a `:`/`=` separator (TOML also allows
    # dotted keys and table headers such as `[mcp_servers.github]`).
    return re.compile(rf"(?<![\w$-])([\"']?){re.escape(key)}\1(?=[\t ]*{_KEY_TAIL[fmt]})")


def _find_key(lines: list[str], start: int, key: str, fmt: str) -> tuple[int, int] | None:
    """Line and column of the key ``key`` searched forward from line ``start``."""
    pattern = _key_pattern(key, fmt)
    for index in range(start, len(lines)):
        match = pattern.search(lines[index])
        if match:
            return index, _utf16_col(lines[index], match.start())
    return None


def _find_element(lines: list[str], key_line: int, key_col: int, wanted: int) -> tuple[int, int] | None:
    """Position of element ``wanted`` in the sequence stored under the key at ``key_line``/``key_col``."""
    line = lines[key_line]
    bracket = _flow_start(line, key_col)
    if bracket is not None:
        return _flow_element(lines, key_line, bracket, wanted)
    return _block_element(lines, key_line, wanted)


def _flow_start(line: str, key_col: int) -> int | None:
    """Column of a ``[`` opening an inline sequence right after the key at ``key_col``."""
    index = key_col
    size = len(line)
    while index < size and (line[index].isalnum() or line[index] in "_-'\"$."):
        index += 1  # skip the key itself
    while index < size and line[index] == " ":
        index += 1
    if index < size and line[index] in ":=.":
        index += 1
    while index < size and line[index] == " ":
        index += 1
    return index if index < size and line[index] == "[" else None


def _flow_element(
    lines: list[str], line_index: int, start: int, wanted: int
) -> tuple[int, int] | None:
    """Position of element ``wanted`` in the flow sequence whose ``[`` is at (line, col)."""
    line, col, depth, index = line_index, start, 0, 0
    expect_value = True
    while line < len(lines):
        text = lines[line]
        while col < len(text):
            char = text[col]
            if char in "\"'":
                opening = col
                col = _skip_quoted(text, col, char)
                if depth == 1 and expect_value:
                    if index == wanted:
                        return line, _utf16_col(text, opening)
                    index += 1
                    expect_value = False
                continue
            if char in "[{":
                depth += 1
            elif char in "]}":
                depth -= 1
                if depth == 0:
                    return None
            elif char == "," and depth == 1:
                expect_value = True
            elif not char.isspace() and depth == 1 and expect_value:
                if index == wanted:
                    return line, _utf16_col(text, col)
                index += 1
                expect_value = False
            col += 1
        line, col = line + 1, 0
    return None


def _skip_quoted(text: str, col: int, quote: str) -> int:
    index = col + 1
    while index < len(text):
        if text[index] == "\\":
            index += 2
        elif text[index] == quote:
            return index + 1
        else:
            index += 1
    return index


def _block_element(lines: list[str], key_line: int, wanted: int) -> tuple[int, int] | None:
    """Position of element ``wanted`` in a YAML block sequence stored under the key at ``key_line``."""
    key_line_text = lines[key_line]
    key_indent = len(key_line_text) - len(key_line_text.lstrip())
    seen = 0
    for index in range(key_line + 1, len(lines)):
        stripped = lines[index].lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(lines[index]) - len(stripped)
        is_item = stripped == "-" or stripped.startswith("- ")
        if indent < key_indent or (indent == key_indent and not is_item):
            break
        if not is_item:
            continue
        if seen == wanted:
            return index, _utf16_col(lines[index], indent)
        seen += 1
    return None


def _find_value(line: str, value: object, start: int = 0) -> int:
    """UTF-16 column of ``value`` in ``line`` at or after ``start``, or ``-1``."""
    if isinstance(value, str):
        head = value.strip().split("\n", 1)[0][:40]
    elif value is None:
        return -1
    else:
        head = json.dumps(value)
    if not head:
        return -1
    columns = [
        found
        for needle in (head, json.dumps(head, ensure_ascii=False)[1:-1])
        if (found := line.find(needle, start)) != -1
    ]
    if not columns:
        return -1
    return _utf16_col(line, min(columns))


def _utf16_col(line: str, index: int) -> int:
    return len(line[:index].encode("utf-16-le")) // 2
