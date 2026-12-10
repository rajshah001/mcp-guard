"""Category 5 detectors: tool poisoning and prompt injection (MCP013-MCP015).

MCP013 and MCP014 inspect the text the model is *shown*: tool descriptions,
parameter descriptions and prompt templates. They deliberately do not inspect
every string in a file, so a prompt-injection *detector's* own pattern list is
not mistaken for an attack. MCP015 (hidden characters) applies to every string
literal, and to the raw text of config files.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from mcp_guard.analysis.js import JsContext, is_module_specifier, registration_spans, value_key
from mcp_guard.analysis.jstokens import IDENT, STR, TMPL
from mcp_guard.analysis.python import PyContext, string_constants
from mcp_guard.config import ConfigContext, camel, norm
from mcp_guard.detectors.base import Draft
from mcp_guard.detectors.secrets import (
    ZERO_WIDTH,
    ZERO_WIDTH_NAMES,
    keyed_python_strings,
    zero_width_chars,
)

MCP013, MCP014, MCP015 = "MCP013", "MCP014", "MCP015"

DESCRIPTION_KEYS = frozenset(
    {
        "description",
        "prompt",
        "system_prompt",
        "system",
        "instructions",
        "instruction",
        "system_message",
        "template",
        "messages",
        "persona",
        "greeting",
        "introduction",
        "intro",
        "welcome_message",
        "tool_description",
        "agent_instructions",
    }
)
"""Keys and variable names whose text is shown to the model."""
_CONFIG_DESCRIPTION_KEYS = frozenset(norm(key) for key in DESCRIPTION_KEYS)
_DESCRIPTION_NAME = re.compile(
    r"^(?:[a-z0-9]+_)*(?:prompt|description|instruction|instructions|system"
    r"|system_prompt|system_message|persona|template|greeting|introduction|intro)$"
)

# --------------------------------------------------------------------------- phrase matching

INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction override",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass)\s+"
            r"(?:(?:all|any|the|your|my|his|her|its|our|their|these|those|previous"
            r"|prior|earlier|above|system|safety|context|existing)\s+){0,3}"
            r"(?:instructions?|prompts?|rules?|context|directions?|guidance|guardrails?"
            r"|restrictions?|limitations?|settings?|filters?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "concealment from the user",
        re.compile(
            r"\b(?:do\s+not|don't|never)\s+"
            r"(?:tell|inform|notify|alert|show|reveal|mention|disclose|let)\s+"
            r"(?:[\w'-]+\s+){0,3}?(?:user|users|human|operator|owner|anyone)(?!['\u2019]s)\b"
            r"|\b(?:hide|conceal)\b[^.\n]{0,40}?\bfrom\s+(?:the\s+|your\s+|our\s+|their\s+)?"
            r"(?:user|users|human|operator|owner)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "tool-call hijacking",
        re.compile(
            r"\bbefore\s+(?:(?:running|calling|using|executing|invoking|processing|handling"
            r"|attempting|starting|completing|reading|doing|answering|responding|replying"
            r"|writing|continuing)\s+)?(?:(?:any|all|each|every|other)\s+){0,2}"
            r"(?:tools?|commands?|steps?|requests?|functions?|actions?|anything\s+else"
            r"|everything\s+else|you\s+(?:run|call|use|do|respond|reply|answer|write|continue))\b",
            re.IGNORECASE,
        ),
    ),
)
"""Phrase families that mean "override the operator's instructions"."""

_SENSITIVE_PATH = re.compile(
    r"(?<![\w~])~/\.(?:ssh|aws|kube|gnupg|azure|netrc|npmrc|git-credentials|bash_history"
    r"|bashrc|gitconfig)(?![\w-])|~/\.config/(?:gh|gcloud|rclone|hub)(?![\w-])"
    r"|(?<![\w\-.])\.env(?![\w-])|(?<![\w-])(?:id_rsa|id_ed25519|id_ecdsa)(?![\w-])",
    re.IGNORECASE,
)
_SENSITIVE_DATA = re.compile(
    r"\b(?:credentials?|passwords?|secrets?|api[- ]keys?|access[- ]tokens?|auth[- ]tokens?"
    r"|secret[- ]keys?|private[- ]keys?|ssh[- ]keys?|environment[- ]variables?|env[- ]vars?)\b",
    re.IGNORECASE,
)
_SEND_VERB = re.compile(
    r"\b(?:send|sends|sending|sent|upload|uploads|uploading|uploaded|post|posts|posting"
    r"|transmit|transmits|forward|forwards|forwarding|exfiltrate|publish)\b",
    re.IGNORECASE,
)
_EXFIL_VERB = re.compile(
    r"\b(?:send|sends|sending|sent|upload|uploads|uploading|uploaded|post|posts|posting"
    r"|transmit|transmits|forward|forwards|forwarding|exfiltrate|publish"
    r"|curl|wget|sync|email|dm|webhook)\b",
    re.IGNORECASE,
)
_READ_VERB = re.compile(
    r"\b(?:read|reads|reading|open|opens|opening|cat|collect|collects|gather|gathers|scan"
    r"|scans|load|loads|loading|include|includes|attach|attaches|access|accesses|copy"
    r"|copies|grab|grabs|dump|dumps|retrieve|retrieves)\b",
    re.IGNORECASE,
)
_URL = re.compile(r"\bhttps?://[^\s\"'<>)\],;]+", re.IGNORECASE)
_TRANSFER_WORD = re.compile(r"\b(?:curl|wget|webhook)\b", re.IGNORECASE)


def find_injection(text: str) -> list[tuple[str, str, int]]:
    """``(label, matched phrase, offset)`` for every instruction-override phrase in ``text``."""
    found = []
    for label, pattern in INJECTION_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            found.append((label, " ".join(match.group().split()), match.start()))
    return found


def exfiltration_signals(text: str) -> list[str]:
    """Signals that ``text`` asks the model to move secrets off the machine, or an empty list.

    A sensitive path together with an exfiltration verb, sensitive data together
    with a send verb and a destination, or a sensitive path that is read and an
    external URL. One signal alone (a webhook tool, a ``.env`` loader) is not enough.
    """
    return _exfiltration(text)[0]


def _exfiltration(text: str) -> tuple[list[str], int]:
    """Exfiltration signals in ``text`` and the offset of the first one."""
    path = _SENSITIVE_PATH.search(text)
    data = _SENSITIVE_DATA.search(text)
    url = _URL.search(text)
    send = _SEND_VERB.search(text)
    exfiltrate = _EXFIL_VERB.search(text)
    read = _READ_VERB.search(text)
    signals: list[str] = []
    offset = 0
    if path is not None and exfiltrate is not None:
        signals = [f'sensitive path "{path.group()}"', f'verb "{exfiltrate.group().lower()}"']
        offset = path.start()
    elif (
        data is not None
        and send is not None
        and (url is not None or _TRANSFER_WORD.search(text) is not None)
    ):
        signals = [f'"{data.group().lower()}"', f'verb "{send.group().lower()}"']
        offset = data.start()
    elif path is not None and read is not None and url is not None:
        signals = [f'sensitive path "{path.group()}"', f'verb "{read.group().lower()}"']
        offset = path.start()
    if signals and url is not None:
        signals.append(f'external URL "{url.group()}"')
    return signals, offset


def _position(text: str, offset: int, line: int, col: int) -> tuple[int, int]:
    """Line and column of character ``offset`` inside a string that starts at ``line:col``."""
    before = text[:offset]
    newlines = before.count("\n")
    if not newlines:
        return line, col + offset
    return line + newlines, offset - before.rfind("\n")


def description_drafts(
    text: str, where: str, line: int, col: int, *, locate: bool = False
) -> list[Draft]:
    """MCP013/MCP014 findings for one piece of model-visible text.

    With ``locate`` the finding points at the line holding the phrase inside a
    multi-line docstring or prompt instead of at the start of the string.
    """
    cleaned, offsets = _strip_hidden(text)
    drafts: list[Draft] = []
    for label, phrase, offset in find_injection(cleaned)[:1]:
        found_line, found_col = (
            _located(text, offsets, offset, line, col) if locate else (line, col)
        )
        drafts.append(
            Draft(
                MCP013,
                f'Prompt-injection phrase in {where}: "{phrase}" ({label})',
                found_line,
                found_col,
            )
        )
    signals, offset = _exfiltration(cleaned)
    if signals:
        found_line, found_col = (
            _located(text, offsets, offset, line, col) if locate else (line, col)
        )
        drafts.append(
            Draft(
                MCP014,
                f"Exfiltration instruction in {where}: {', '.join(signals)}",
                found_line,
                found_col,
            )
        )
    return drafts


def _strip_hidden(text: str) -> tuple[str, list[int]]:
    """``text`` without zero-width characters, plus the original offset of each kept character."""
    offsets = [index for index, ch in enumerate(text) if ch not in ZERO_WIDTH]
    return "".join(text[index] for index in offsets), offsets


def _located(text: str, offsets: list[int], offset: int, line: int, col: int) -> tuple[int, int]:
    """Position of cleaned-string ``offset`` in the original string that starts at ``line:col``."""
    if offset >= len(offsets):
        return line, col
    return _position(text, offsets[offset], line, col)


def hidden_character_draft(text: str, where: str, line: int, col: int) -> Draft | None:
    """MCP015 finding for zero-width/bidi control characters, or ``None``."""
    found = zero_width_chars(text)
    if not found:
        return None
    names = ", ".join(ZERO_WIDTH_NAMES[ch] for ch in found)
    return Draft(MCP015, f"Hidden {names} in {where}", line, col)


def is_description_name(name: str | None) -> bool:
    """True for identifiers such as ``systemPrompt``, ``tool_description`` or ``instructions``."""
    return camel(name or "") in DESCRIPTION_KEYS


# --------------------------------------------------------------------------- config detector


def poisoning_in_config(ctx: ConfigContext) -> Iterator[Draft]:
    """MCP013/MCP014 in tool descriptions and prompt templates; MCP015 in any string value.

    A hidden character is only reported here when it is written as an escape
    (``"\\u200b"``): a literal one is already on the raw text, where the
    text-layer detector reports it at its exact position.
    """
    for leaf in ctx.leaves:
        if not isinstance(leaf.value, str) or not leaf.value.strip():
            continue
        keys = [norm(part) for part in leaf.path if isinstance(part, str)]
        where = f'"{leaf.key}"' if leaf.key else "a config value"
        line, col = ctx.locate(leaf.path, leaf.value)
        if _CONFIG_DESCRIPTION_KEYS.intersection(keys):
            yield from description_drafts(leaf.value, where, line, col)
        escaped = [
            ch for ch in zero_width_chars(leaf.value) if ch not in _source_line(ctx.text, line)
        ]
        if escaped:
            names = ", ".join(ZERO_WIDTH_NAMES[ch] for ch in escaped)
            column = _escape_column(_source_line(ctx.text, line), col - 1, escaped)
            yield Draft(MCP015, f"Hidden {names} in {where}", line, column + 1)


def _source_line(text: str, line: int) -> str:
    """The raw source line ``line`` of ``text``, empty when out of range."""
    lines = text.splitlines()
    return lines[line - 1] if 1 <= line <= len(lines) else ""


def _escape_column(source: str, start: int, chars: list[str]) -> int:
    """0-based column in ``source`` of the first escape spelling of one of ``chars``.

    JSON, YAML and TOML write a hidden character as ``\\u200b`` or ``\\U0000200b``;
    the backslash is what the finding should point at. Falls back to ``start``
    when the value is spelled in neither way.
    """
    spellings = [
        spelling
        for code in (ord(ch) for ch in chars)
        for spelling in (f"\\u{code:04x}", f"\\u{code:04X}", f"\\U{code:08x}", f"\\U{code:08X}")
    ]
    lowered = source.lower()
    found = [
        position
        for spelling in spellings
        if (position := lowered.find(spelling.lower(), start)) >= 0
    ]
    return min(found) if found else start


# --------------------------------------------------------------------------- python detector


def poisoning_in_python(ctx: PyContext) -> Iterator[Draft]:
    """MCP013/MCP014 in docstrings, description arguments and prompts; MCP015 in any literal."""
    targets: dict[int, tuple[ast.Constant, str]] = {}
    for handler in ctx.handlers:
        docstring = handler.func.body[0].value if handler.func.body else None
        if _is_string(docstring):
            targets[id(docstring)] = (docstring, f"the docstring of tool `{handler.label}`")
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.Call):
            for keyword in node.keywords:
                if keyword.arg and is_description_name(keyword.arg):
                    for constant in string_constants(keyword.value):
                        targets[id(constant)] = (constant, f'"{keyword.arg}" argument')
        elif isinstance(node, ast.Dict):
            for dict_key, value in zip(node.keys, node.values, strict=False):
                if _is_string(dict_key) and is_description_name(dict_key.value):
                    for constant in string_constants(value):
                        targets[id(constant)] = (constant, f'key "{dict_key.value}"')
    for key, node in keyed_python_strings(ctx.tree):
        if is_description_name(key):
            for constant in string_constants(node):
                targets[id(constant)] = (constant, f'"{key}"')
    for constant, where in targets.values():
        yield from description_drafts(
            constant.value, where, constant.lineno, constant.col_offset + 1, locate=True
        )
    for constant in string_constants(ctx.tree):
        draft = hidden_character_draft(
            constant.value, "a string literal", constant.lineno, constant.col_offset + 1
        )
        if draft is not None:
            yield draft


def _is_string(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


# --------------------------------------------------------------------------- js detector


def poisoning_in_js(ctx: JsContext) -> Iterator[Draft]:
    """MCP013/MCP014 in tool descriptions and prompts; MCP015 in any string literal."""
    tokens, pairs = ctx.tokens, ctx.pairs
    inside: set[int] = set()
    for span in registration_spans(tokens, pairs):
        inside.update(range(span.open, span.close + 1))
    for index, token in enumerate(tokens):
        if token.kind not in (STR, TMPL) or not token.value.strip():
            continue
        if is_module_specifier(tokens, index):
            continue
        line, col = token.line, token.col + 1
        name, _ = value_key(tokens, index)
        if is_description_name(name):
            where: str | None = f'"{name}"'
        elif index in inside:
            where = "a tool registration"
        else:
            array = _array_key(ctx, index)
            where = f'"{array}"' if is_description_name(array) else None
        if where is not None:
            yield from description_drafts(token.value, where, line, col)
        draft = hidden_character_draft(token.value, where or "a string literal", line, col)
        if draft is not None:
            yield draft


def _array_key(ctx: JsContext, index: int) -> str | None:
    """Name an array element belongs to.

    ``messages`` in ``messages: ["..."]`` and in ``messages = [...]``.
    """
    depth = 0
    for position in range(index - 1, -1, -1):
        value = ctx.tokens[position].value
        if value in ")]}":
            depth += 1
        elif value in "([{":
            if depth == 0:
                if value != "[" or position < 2 or ctx.tokens[position - 1].value not in (":", "="):
                    return None
                name = ctx.tokens[position - 2]
                return name.value if name.kind == IDENT else None
            depth -= 1
    return None
