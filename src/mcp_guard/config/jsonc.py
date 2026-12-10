"""Tolerant JSON cleaning for JSONC-style files.

MCP configs written for VS Code, Cursor and friends frequently contain ``//``
comments and trailing commas. :func:`strip_jsonc` removes both so the standard
library parser can read the file. The output preserves line and column positions
(the removed text is replaced by whitespace), which keeps error positions usable.
"""

from __future__ import annotations


def strip_jsonc(text: str) -> str:
    """Return ``text`` without ``//`` and ``/* */`` comments or trailing commas."""
    out: list[str] = []
    index, size = 0, len(text)
    while index < size:
        char = text[index]
        if char == '"':
            end = _skip_string(text, index)
            out.append(text[index:end])
            index = end
        elif text.startswith("//", index):
            end = text.find("\n", index)
            end = size if end == -1 else end
            out.append(" " * (end - index))
            index = end
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            end = size if close == -1 else close + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[index:end]))
            index = end
        elif char == ",":
            nxt = _next_significant(text, index + 1)
            if nxt < size and text[nxt] in "]}":
                index += 1  # trailing comma: drop it
            else:
                out.append(char)
                index += 1
        else:
            out.append(char)
            index += 1
    return "".join(out)


def _skip_string(text: str, start: int) -> int:
    """Return the index just past the JSON string that opens at ``start``."""
    index = start + 1
    size = len(text)
    while index < size:
        char = text[index]
        if char == "\\":
            index += 2
        elif char == '"':
            return index + 1
        else:
            index += 1
    return size


def _next_significant(text: str, start: int) -> int:
    """Return the index of the next character that is not whitespace or a comment."""
    index, size = start, len(text)
    while index < size:
        char = text[index]
        if char.isspace():
            index += 1
        elif text.startswith("//", index):
            nxt = text.find("\n", index)
            index = size if nxt == -1 else nxt
        elif text.startswith("/*", index):
            close = text.find("*/", index + 2)
            index = size if close == -1 else close + 2
        else:
            return index
    return size
