"""A fast, dependency-free tokenizer for JavaScript and TypeScript source.

This is deliberately not a parser. It splits source into significant tokens
(identifiers, strings, template literals, numbers, punctuation and regex
literals) with positions, and drops comments. That is all the detectors need to
match imports, calls and object-literal keys structurally.

Template literals are single tokens; ``interp`` tells whether they contain
``${...}``. Each ``)`` token records the token that preceded its matching ``(``
(``head``), which lets the tokenizer tell ``if (a) /re/`` from ``(a + b) / 2``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

STR = "str"
TMPL = "tmpl"
IDENT = "ident"
NUM = "num"
PUNCT = "punct"
REGEX = "regex"

_IDENT_START = r"A-Za-z_$\u0080-\uffff"
_IDENT_PART = r"A-Za-z0-9_$\u0080-\uffff"

_WS_COMMENT = re.compile(r"\s+|//[^\n]*|/\*.*?\*/", re.DOTALL)

_MASTER = re.compile(
    rf"""
      (?P<dstr>"(?:\\.|[^"\\\n])*")
    | (?P<sstr>'(?:\\.|[^'\\\n])*')
    | (?P<num>
        0[xX][0-9a-fA-F][0-9a-fA-F_]*n?
        | \d[\d_]*(?:\.\d[\d_]*)?(?:[eE][+-]?\d+)?n?
        | \.\d[\d_]*(?:[eE][+-]?\d+)?n?
      )
    | (?P<ident>[{_IDENT_START}][{_IDENT_PART}]*)
    | (?P<punct>
        =>|\.\.\.|===|!==|\*\*=|&&=|\|\|=|\?\?=|\?\.|\?\?|>>>|<<|>>|\*\*|&&|\|\|
        |==|!=|<=|>=|\+=|-=|\*=|%=|&=|\|=|\^=|\+\+|--|[{{}}()\[\],;:.?<>=!+\-*/%&|^~@#]
      )
    """,
    re.VERBOSE | re.DOTALL,
)

_REGEX_KEYWORDS = frozenset(
    {
        "return",
        "typeof",
        "instanceof",
        "in",
        "of",
        "new",
        "delete",
        "void",
        "throw",
        "case",
        "do",
        "else",
        "yield",
        "await",
    }
)

_CONTROL_HEADS = frozenset({"if", "while", "for", "with"})

_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "b": "\b",
    "f": "\f",
    "v": "\v",
    "0": "\0",
}


@dataclass(frozen=True)
class Token:
    kind: str
    """One of ``ident``, ``str``, ``tmpl``, ``num``, ``punct``, ``regex``."""
    value: str
    """Decoded text for strings and templates; the source text otherwise."""
    line: int
    """1-based line number."""
    col: int
    """0-based UTF-16 column."""
    interp: bool = False
    """Template literal contains at least one ``${...}``."""
    head: str | None = None
    """For ``)``: the token before the matching ``(`` (``if``, a callee name, ``;``, ...).

    It is ``None`` when the parenthesis opens the file. ``if (a) /re/`` starts a
    regex while ``(a + b) / 2`` is a division: the head tells them apart.
    """


def tokenize(text: str) -> list[Token]:
    """Split JavaScript/TypeScript ``text`` into significant tokens."""
    if text.startswith("\ufeff"):
        text = text[1:]
    if text.startswith("#!"):  # shebang
        newline = text.find("\n")
        text = text[newline + 1 :] if newline != -1 else ""

    tokens: list[Token] = []
    paren_stack: list[str | None] = []
    pos, size = 0, len(text)
    line, line_start = 1, 0
    while pos < size:
        char = text[pos]
        if char.isspace() or (char == "/" and text.startswith(("//", "/*"), pos)):
            match = _WS_COMMENT.match(text, pos)
            end = match.end() if match else pos + 1
            newlines = text.count("\n", pos, end)
            if newlines:
                line += newlines
                line_start = text.rfind("\n", pos, end) + 1
            pos = end
            continue

        start, start_line, start_col = pos, line, pos - line_start
        token: Token | None = None
        if char == "`":
            pos, interp = _scan_template(text, pos)
            token = Token(TMPL, _decode(text[start:pos]), start_line, start_col, interp)
        elif char == "/" and _regex_allowed(tokens):
            end = _scan_regex(text, pos)
            if end is not None:
                token = Token(REGEX, text[start:end], start_line, start_col)
                pos = end
        if token is None:
            match = _MASTER.match(text, pos)
            if match is None:  # stray quote or unsupported character: skip it
                pos += 1
                continue
            pos = match.end()
            kind, value = match.lastgroup, match.group()
            if kind == IDENT:
                token = Token(IDENT, value, start_line, start_col)
            elif kind == NUM:
                token = Token(NUM, value, start_line, start_col)
            elif kind in ("dstr", "sstr"):
                token = Token(STR, _decode(value), start_line, start_col)
            elif value == "(":
                paren_stack.append(tokens[-1].value if tokens else None)
                token = Token(PUNCT, value, start_line, start_col)
            elif value == ")":
                token = Token(
                    PUNCT,
                    value,
                    start_line,
                    start_col,
                    head=paren_stack.pop() if paren_stack else None,
                )
            else:
                token = Token(PUNCT, value, start_line, start_col)
        tokens.append(token)
        newlines = text.count("\n", start, pos)
        if newlines:
            line += newlines
            line_start = text.rfind("\n", start, pos) + 1
    return tokens


def _regex_allowed(tokens: list[Token]) -> bool:
    """Decide whether a ``/`` at the current position can open a regex literal."""
    if not tokens:
        return True
    prev = tokens[-1]
    if prev.kind in (STR, TMPL, NUM, REGEX):
        return False
    if prev.kind == IDENT:
        return prev.value in _REGEX_KEYWORDS
    if prev.value == ")":
        # `if (a) /re/.test(a)` starts a regex; `(a + b) / 2` is division.
        return prev.head in _CONTROL_HEADS
    # operators and `(`, `[`, `{`, `,`, `;`, `:`, `=>` all allow a regex
    return prev.value != "]" and prev.value not in ("++", "--")


def _scan_regex(text: str, start: int) -> int | None:
    """Return the index just past the regex literal at ``start``, if there is one."""
    index, size, in_class = start + 1, len(text), False
    while index < size:
        char = text[index]
        if char == "\\":
            index += 2
        elif char == "\n":
            return None
        elif char == "[":
            in_class = True
            index += 1
        elif char == "]":
            in_class = False
            index += 1
        elif char == "/" and not in_class:
            index += 1
            while index < size and text[index].isalpha():
                index += 1
            return index
        else:
            index += 1
    return None


def _scan_template(text: str, start: int) -> tuple[int, bool]:
    """Return the index just past the template literal at ``start`` and whether it interpolates."""
    index, size, interp = start + 1, len(text), False
    while index < size:
        char = text[index]
        if char == "\\":
            index += 2
        elif char == "`":
            return index + 1, interp
        elif char == "$" and text.startswith("${", index):
            interp = True
            index = _scan_braces(text, index + 2)
        else:
            index += 1
    return size, interp


def _scan_braces(text: str, start: int) -> int:
    """Return the index just past the ``}`` closing the interpolation at ``start``."""
    index, size, depth = start, len(text), 1
    while index < size:
        char = text[index]
        if char in "\"'":
            index = _scan_string(text, index)
            continue
        if char == "`":
            index, _ = _scan_template(text, index)
            continue
        if text.startswith("//", index):
            index = text.find("\n", index)
            index = size if index == -1 else index
            continue
        if text.startswith("/*", index):
            index = text.find("*/", index + 2)
            index = size if index == -1 else index + 2
            continue
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return size


def _scan_string(text: str, start: int) -> int:
    """Return the index just past the quoted string at ``start`` (or just past its quote)."""
    quote = text[start]
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
        elif char == quote:
            return index + 1
        elif char == "\n":
            return index  # unterminated: do not swallow the rest of the file
        else:
            index += 1
    return len(text)


def _decode(raw: str) -> str:
    """Decode the escape sequences of a string or template literal token."""
    body = raw[1:-1]
    if "\\" not in body:
        return body
    out: list[str] = []
    index, size = 0, len(body)
    while index < size:
        char = body[index]
        if char != "\\" or index + 1 >= size:
            out.append(char)
            index += 1
            continue
        nxt = body[index + 1]
        if nxt == "\n":  # line continuation
            index += 2
            continue
        if nxt == "\r" and body[index + 2 : index + 3] == "\n":
            index += 3
            continue
        if nxt == "u" and body[index + 2 : index + 3] == "{":
            end = body.find("}", index + 3)
            if end == -1:  # malformed: keep the backslash literally
                out.append(char)
                index += 1
                continue
            out.append(_hex(body[index + 3 : end]))
            index = end + 1
        elif nxt in ("u", "x"):
            width = 4 if nxt == "u" else 2
            out.append(_hex(body[index + 2 : index + 2 + width]))
            index += 2 + width
        else:
            out.append(_ESCAPES.get(nxt, nxt))
            index += 2
    return "".join(out)


def _hex(digits: str) -> str:
    try:
        return chr(int(digits, 16))
    except ValueError:
        return digits
