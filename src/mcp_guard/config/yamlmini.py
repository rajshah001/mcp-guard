"""A small YAML reader for the subset used by MCP and agent config files.

The reader avoids a PyYAML dependency. It supports block mappings and sequences,
flow collections (``[a, b]``, ``{k: v}``), single/double quoted and plain scalars,
literal/folded block scalars, comments and the common YAML 1.1 scalar types.
Anything else (anchors, aliases, tags, multiple documents) raises
:class:`YamlError`, so the caller can fall back to text-level rules instead of
silently skipping the file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


class YamlError(ValueError):
    """The input uses YAML syntax this reader does not support."""


@dataclass(frozen=True)
class _Line:
    number: int
    """0-based line number."""
    indent: int
    content: str
    """Comment-stripped body; empty for blank lines."""
    raw: str
    """Original line without the trailing newline."""


_BOOLS = {"true": True, "yes": True, "on": True, "false": False, "no": False, "off": False}
_NULLS = {"", "null", "~"}
_INT_RE = re.compile(r"[-+]?(?:0[0-7]+|0o[0-7]+|0x[0-9a-fA-F]+|[0-9]+)")
_FLOAT_RE = re.compile(r"[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+)(?:[eE][-+]?[0-9]+)?")
_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "b": "\b",
    "f": "\f",
    "0": "\0",
    "a": "\a",
    "v": "\v",
    "e": "\x1b",
    " ": " ",
    "N": "\x85",
    "_": "\xa0",
    "L": "\u2028",
    "P": "\u2029",
}


class _FlowIncomplete(Exception):
    """A flow collection runs past the end of the text gathered so far."""


def parse_yaml(text: str) -> object:
    """Parse ``text`` and return plain Python data, or raise :class:`YamlError`."""
    return _Parser(text).parse()


def _read_lines(text: str) -> list[_Line]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines: list[_Line] = []
    for number, raw in enumerate(text.split("\n")):
        body = raw.lstrip(" ")
        if body.startswith("\t"):
            raise YamlError("tab indentation is not supported")
        content = _strip_comment(body.rstrip())
        lines.append(_Line(number, len(raw) - len(body), content.rstrip(), raw.rstrip()))
    return lines


def _strip_comment(body: str) -> str:
    index, size, quote = 0, len(body), ""
    while index < size:
        char = body[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or body[index - 1] in " \t"):
            return body[:index].rstrip()
        index += 1
    return body


def _mapping_split(content: str) -> tuple[str, str] | None:
    """Split ``key: value`` and return both parts, or ``None`` for a non-mapping line."""
    index, size, quote, depth = 0, len(content), "", 0
    while index < size:
        char = content[index]
        if quote:
            if char == "\\" and quote == '"':
                index += 2
                continue
            if char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
        elif char == ":" and depth == 0 and (index + 1 == size or content[index + 1] in " \t"):
            return content[:index].rstrip(), content[index + 1 :].strip()
        index += 1
    if content.startswith("? "):
        raise YamlError("complex mapping keys are not supported")
    return None


def _unquote(text: str, start: int) -> tuple[str, int]:
    """Decode the quoted scalar opening at ``start``; return its value and end index."""
    quote = text[start]
    index, size, out = start + 1, len(text), []
    while index < size:
        char = text[index]
        if char == "\\" and quote == '"':
            if index + 1 >= size:
                raise YamlError("dangling escape in quoted scalar")
            value, index = _unescape(text, index + 1)
            out.append(value)
            continue
        if char == quote:
            if quote == "'" and text.startswith("''", index):
                out.append("'")
                index += 2
                continue
            return "".join(out), index + 1
        out.append(char)
        index += 1
    raise YamlError("unterminated quoted scalar")


def _unescape(text: str, index: int) -> tuple[str, int]:
    """Decode the escape whose introducer is at ``index``; return its value and end index."""
    char = text[index]
    widths = {"x": 2, "u": 4, "U": 8}
    if char in widths:
        width = widths[char]
        try:
            return chr(int(text[index + 1 : index + 1 + width], 16)), index + 1 + width
        except ValueError as exc:
            raise YamlError("invalid numeric escape in quoted scalar") from exc
    return _SIMPLE_ESCAPES.get(char, char), index + 1


def _convert_plain(text: str) -> object:
    """Apply the YAML core-schema scalar types to a plain scalar."""
    if text in _NULLS:
        return None
    lowered = text.lower()
    if lowered in _BOOLS:
        return _BOOLS[lowered]
    if _INT_RE.fullmatch(text):
        if text.startswith(("0o", "-0o", "+0o", "0x", "-0x", "+0x")):
            return int(text, 0)
        base = 8 if re.fullmatch(r"[-+]?0[0-7]+", text) else 10
        return int(text, base)
    if _FLOAT_RE.fullmatch(text):
        return float(text)
    if lowered in (".inf", "+.inf"):
        return float("inf")
    if lowered == "-.inf":
        return float("-inf")
    if lowered == ".nan":
        return float("nan")
    return text


class _FlowParser:
    """Recursive-descent reader for flow collections such as ``[a, {b: 1}]``."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def parse(self) -> tuple[object, int]:
        value = self._value()
        self._ws()
        if self.pos != len(self.text):
            raise YamlError(f"unexpected content after flow collection: {self.text[self.pos :]!r}")
        return value, self.pos

    def _ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos] in " \t\n":
            self.pos += 1

    def _value(self) -> object:
        self._ws()
        if self.pos >= len(self.text):
            raise _FlowIncomplete
        char = self.text[self.pos]
        if char == "[":
            return self._collection("]")
        if char == "{":
            return self._collection("}")
        if char in "\"'":
            value, self.pos = _unquote(self.text, self.pos)
            return value
        start = self.pos
        while self.pos < len(self.text):
            char = self.text[self.pos]
            if char in ",]\n}" or (
                char == ":"
                and self.pos + 1 < len(self.text)
                and self.text[self.pos + 1] in " \t\n,]}"
            ):
                break
            self.pos += 1
        return _convert_plain(self.text[start : self.pos].strip())

    def _collection(self, closing: str) -> object:
        self.pos += 1
        items: list[object] = []
        is_map = closing == "}"
        result: dict[object, object] = {}
        while True:
            self._ws()
            if self.pos >= len(self.text):
                raise _FlowIncomplete
            if self.text[self.pos] == closing:
                self.pos += 1
                return result if is_map else items
            key = self._value()
            if is_map:
                self._ws()
                if self.pos >= len(self.text):
                    raise _FlowIncomplete
                if self.text[self.pos] != ":":
                    raise YamlError(f"expected ':' in flow mapping near {self.text[self.pos :]!r}")
                self.pos += 1
                result[key] = self._value()
            else:
                items.append(key)
            self._ws()
            if self.pos >= len(self.text):
                raise _FlowIncomplete
            char = self.text[self.pos]
            if char == ",":
                self.pos += 1
            elif char == closing:
                self.pos += 1
                return result if is_map else items
            else:
                raise YamlError(f"expected ',' or '{closing}' in flow collection")


class _Parser:
    def __init__(self, text: str) -> None:
        self._all = _read_lines(text)
        self.lines = [line for line in self._all if line.content]
        self._strip_header()

    def _strip_header(self) -> None:
        lines = self.lines
        while lines and lines[0].content.startswith(("%YAML", "%TAG")):
            lines.pop(0)
        if lines and lines[0].content.startswith("---"):
            first = lines[0]
            rest = first.content[3:].strip()
            if rest:
                offset = first.indent + len(first.content) - len(rest)
                lines[0] = _Line(first.number, offset, rest, first.raw)
            else:
                lines.pop(0)
        if any(line.content.startswith(("---", "...")) for line in lines):
            raise YamlError("multi-document YAML is not supported")

    def parse(self) -> object:
        if not self.lines:
            return None
        value, index = self._node(0, self.lines[0].indent)
        if index != len(self.lines):
            raise YamlError(f"unexpected content at line {self.lines[index].number + 1}")
        return value

    @staticmethod
    def _is_item(content: str) -> bool:
        return content == "-" or content.startswith("- ")

    def _node(self, index: int, indent: int, first: _Line | None = None) -> tuple[object, int]:
        line = first or self.lines[index]
        content = line.content
        if self._is_item(content):
            return self._sequence(index, indent, first)
        if content[0] in "[{":
            return self._flow(index + 1, content)
        if _mapping_split(content) is None:
            return self._inline(index + 1, content, line)
        return self._mapping(index, indent, first)

    def _mapping(self, index: int, indent: int, first: _Line | None = None) -> tuple[dict, int]:
        result: dict = {}
        override = first
        while True:
            # `first` is a line the caller already consumed (e.g. `- key: value`),
            # so only lines taken from `self.lines` advance the index.
            if override is not None:
                line, override = override, None
            elif index < len(self.lines) and self.lines[index].indent == indent:
                line = self.lines[index]
                index += 1
            else:
                break
            split = _mapping_split(line.content)
            if split is None:
                raise YamlError(f"expected 'key: value' at line {line.number + 1}")
            key_text, rest = split
            key = _scalar(key_text)
            if rest == "":
                nxt = self.lines[index] if index < len(self.lines) else None
                if nxt is not None and nxt.indent > indent:
                    value, index = self._node(index, nxt.indent)
                elif nxt is not None and nxt.indent == indent and self._is_item(nxt.content):
                    value, index = self._sequence(index, indent)
                else:
                    value = None
            elif rest[0] in "|>":
                value, index = self._block_scalar(index, indent, rest, line.number)
            elif rest[0] in "[{":
                value, index = self._flow(index, rest)
            else:
                value, index = self._inline(index, rest, line)
            result[key] = value
        return result, index

    def _sequence(self, index: int, indent: int, first: _Line | None = None) -> tuple[list, int]:
        result: list = []
        override = first
        while True:
            if override is not None:
                line, override = override, None
            elif (
                index < len(self.lines)
                and self.lines[index].indent == indent
                and self._is_item(self.lines[index].content)
            ):
                line = self.lines[index]
                index += 1
            else:
                break
            rest = line.content[1:].strip()
            column = line.indent + len(line.content) - len(rest)
            if not rest:
                nxt = self.lines[index] if index < len(self.lines) else None
                if nxt is not None and nxt.indent > indent:
                    value, index = self._node(index, nxt.indent)
                else:
                    value = None
            elif rest[0] in "|>":
                value, index = self._block_scalar(index, indent, rest, line.number)
            else:
                item = _Line(line.number, column, rest, line.raw)
                split = _mapping_split(rest)
                if rest[0] in "[{":
                    value, index = self._flow(index, rest)
                elif split is not None:
                    value, index = self._mapping(index, column, item)
                elif self._is_item(rest):
                    value, index = self._sequence(index, column, item)
                else:
                    value, index = self._inline(index, rest, item)
            result.append(value)
        return result, index

    def _inline(self, index: int, rest: str, line: _Line) -> tuple[object, int]:
        value = _scalar(rest)
        while index < len(self.lines):
            nxt = self.lines[index]
            if nxt.indent <= line.indent or self._is_entry(nxt.content):
                break
            if rest[0] in "\"'":
                raise YamlError("multi-line quoted scalars are not supported")
            value = f"{value} {nxt.content.strip()}"
            index += 1
        return value, index

    @staticmethod
    def _is_entry(content: str) -> bool:
        return (
            content[0] in "[{"
            or content.startswith("? ")
            or _Parser._is_item(content)
            or _mapping_split(content) is not None
        )

    def _flow(self, index: int, rest: str) -> tuple[object, int]:
        text = rest
        while True:
            try:
                value, _ = _FlowParser(text).parse()
                return value, index
            except _FlowIncomplete:
                if index >= len(self.lines):
                    raise YamlError("unterminated flow collection") from None
                text += "\n" + self.lines[index].content
                index += 1

    def _block_scalar(
        self, index: int, indent: int, header: str, header_number: int
    ) -> tuple[str, int]:
        explicit = re.search(r"[1-9]", header)
        chomp = "-" if header.endswith("-") else "+" if header.endswith("+") else ""
        lines = self._all
        start = header_number + 1
        block_indent: int | None = None
        if explicit:
            block_indent = indent + int(explicit.group())
        else:
            scan = start
            while scan < len(lines) and not lines[scan].raw.strip():
                scan += 1
            if scan < len(lines):
                block_indent = len(lines[scan].raw) - len(lines[scan].raw.lstrip(" "))
        if block_indent is None or block_indent <= indent:
            return "", index
        chunks: list[str] = []
        scan = start
        while scan < len(lines):
            raw = lines[scan].raw
            if not raw.strip():
                chunks.append("")
            elif len(raw) - len(raw.lstrip(" ")) < block_indent:
                break
            else:
                chunks.append(raw[block_indent:])
            scan += 1
        trailing = 0
        while chunks and chunks[-1] == "":
            chunks.pop()
            trailing += 1
        body = "\n".join(chunks) if header[0] == "|" else _fold(chunks)
        if not chunks:
            body = ""
        elif chomp != "-":
            body += "\n" * (1 + trailing if chomp == "+" else 1)
        while index < len(self.lines) and self.lines[index].number < scan:
            index += 1
        return body, index


def _fold(chunks: list[str]) -> str:
    out: list[str] = []
    previous_more_indented = False
    previous_blank = False
    for chunk in chunks:
        more_indented = chunk.startswith((" ", "\t"))
        if not out or previous_blank or more_indented or previous_more_indented:
            out.append(("\n" if out else "") + chunk)
        else:
            out.append(" " + chunk)
        previous_more_indented = more_indented
        previous_blank = chunk == ""
    return "".join(out)


def _scalar(text: str) -> object:
    """Parse a single quoted or plain scalar."""
    text = text.strip()
    if text and text[0] in "\"'":
        value, end = _unquote(text, 0)
        if text[end:].strip():
            raise YamlError(f"unexpected content after quoted scalar: {text[end:]!r}")
        return value
    if text[:1] in ("&", "*", "!"):
        raise YamlError(f"YAML '{text[0]}' indicators are not supported")
    if text[0] in "[{":
        raise YamlError("unterminated flow collection")
    return _convert_plain(text)
