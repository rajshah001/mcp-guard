"""Structural helpers on top of the JS/TS token stream.

Everything here is index arithmetic over :class:`~mcp_guard.analysis.jstokens.Token`
lists: matching brackets, resolving which local names are bound to
``child_process``/``fs`` imports, and finding the parameters of tool-handler
callbacks. No parse tree is built.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from mcp_guard.analysis.jstokens import IDENT, PUNCT, STR, Token, tokenize

SHELL_MODULES = frozenset(
    {
        "child_process",
        "node:child_process",
        "child_process/promises",
        "node:child_process/promises",
        "shelljs",
    }
)
FS_MODULES = frozenset(
    {
        "fs",
        "node:fs",
        "fs/promises",
        "node:fs/promises",
        "fs-extra",
        "node:fs-extra",
        "graceful-fs",
    }
)
KNOWN_MODULES = SHELL_MODULES | FS_MODULES

_OPENERS = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = {")": "(", "]": "[", "}": "{"}
_DECLARE = frozenset({"const", "let", "var"})


@dataclass
class JsContext:
    """A tokenized JavaScript/TypeScript file plus indexes used by the detectors."""

    path: Path
    rel: str
    text: str
    tokens: list[Token]
    pairs: dict[int, int] = field(default_factory=dict)
    """Opening bracket index -> closing bracket index and vice versa."""
    bindings: dict[str, str] = field(default_factory=dict)
    """Local name -> ``module`` (default/namespace import) or ``module#export``."""

    def close(self, index: int) -> int | None:
        """Index of the bracket matching the one at ``index``."""
        return self.pairs.get(index)

    def position(self, index: int) -> tuple[int, int]:
        """1-based ``(line, column)`` of the token at ``index``."""
        token = self.tokens[index]
        return token.line, token.col + 1


def build_js(path: Path, rel: str, text: str) -> JsContext:
    """Tokenize a JS/TS file and compute bracket pairs and module bindings."""
    tokens = tokenize(text)
    return JsContext(
        path=path,
        rel=rel,
        text=text,
        tokens=tokens,
        pairs=pair_brackets(tokens),
        bindings=module_bindings(tokens),
    )


def pair_brackets(tokens: list[Token]) -> dict[int, int]:
    """Map every bracket token index to its matching partner."""
    pairs: dict[int, int] = {}
    stack: list[tuple[str, int]] = []
    for index, token in enumerate(tokens):
        if token.kind != PUNCT:
            continue
        if token.value in _OPENERS:
            stack.append((token.value, index))
        elif token.value in _CLOSERS and stack and stack[-1][0] == _CLOSERS[token.value]:
            _, opener = stack.pop()
            pairs[opener] = index
            pairs[index] = opener
    return pairs


def call_open(tokens: list[Token], index: int) -> int | None:
    """Index of the ``(`` opening the call whose callee token is at ``index``.

    TypeScript type arguments (``run<string>(x)``) are skipped.
    """
    size = len(tokens)
    position = index + 1
    if position < size and tokens[position].value == "<":
        depth = braces = 0
        while position < size:
            value = tokens[position].value
            if tokens[position].kind == PUNCT:
                if value in ("<", "<<"):
                    depth += 2 if value == "<<" else 1
                elif value in (">", ">>", ">>>"):
                    depth -= {">": 1, ">>": 2, ">>>": 3}[value]
                elif value == "{":
                    braces += 1
                elif value == "}":
                    braces -= 1
                elif braces == 0 and value in (";", "(", ")"):
                    return None  # not type arguments
                if depth == 0:
                    position += 1
                    break
            position += 1
        else:
            return None
    if position < size and tokens[position].value == "(":
        return position
    return None


def member_chain(tokens: list[Token], index: int) -> tuple[int | None, list[str], bool]:
    """Describe ``a.b.c`` for the identifier used as a member at ``index``.

    Returns ``(root index, [root, ..., leaf], root_is_expression)``. The root is
    the leftmost identifier of the chain; ``root_is_expression`` is True when
    something that is not an identifier precedes the chain, e.g. ``require("x").exec``.
    """
    position, chain = index, []
    while True:
        chain.append(tokens[position].value)
        if (
            position >= 2
            and tokens[position - 1].value in (".", "?.")
            and tokens[position - 2].kind == IDENT
        ):
            position -= 2
        else:
            break
    expression = position >= 2 and tokens[position - 1].value in (".", "?.")
    root = position - 2 if expression else position
    return root, chain[::-1], expression


def module_name_at_root(tokens: list[Token], root: int) -> str | None:
    """Module specifier when the member root is a ``require("m")``/``import("m")`` call."""
    if root is None or tokens[root].value != ")":
        return None
    if (
        root >= 3
        and tokens[root - 1].kind == STR
        and tokens[root - 2].value == "("
        and tokens[root - 3].kind == IDENT
        and tokens[root - 3].value in ("require", "import")
    ):
        return tokens[root - 1].value
    return None


def value_key(tokens: list[Token], index: int) -> tuple[str | None, str | None]:
    """Name a string literal is stored under, and how.

    Returns ``(name, context)`` where context is ``assign`` (``key = "x"``,
    ``process.env.KEY = "x"``, a default parameter), ``prop`` (``key: "x"``) or
    ``fallback`` (``process.env.KEY || "x"``). ``(None, None)`` when the literal
    is not stored under a name.
    """
    if index < 2:
        return None, None
    operator, name = tokens[index - 1], tokens[index - 2]
    if operator.value in ("||", "??") and name.kind == IDENT:
        return name.value, "fallback"
    if operator.value == "=":
        default, _ = _lhs(tokens, index - 1)  # steps over TypeScript type annotations
        return default, "assign" if default is not None else None
    if operator.value == ":" and name.kind == IDENT:
        if index >= 3 and tokens[index - 3].value == "?":
            return None, None  # ternary `cond ? name : "literal"`
        return name.value, "prop"
    return None, None


def is_module_specifier(tokens: list[Token], index: int) -> bool:
    """True when the string at ``index`` is the module of an import or ``require``."""
    if index == 0:
        return False
    previous = tokens[index - 1]
    if previous.value in ("from", "import"):
        return True
    return index >= 3 and previous.value == "(" and tokens[index - 2].value in ("require", "import")


def module_bindings(tokens: list[Token]) -> dict[str, str]:
    """Map local names to the ``child_process``/``fs`` modules they were imported from."""
    bindings: dict[str, str] = {}
    for _ in range(3):  # a few passes resolve `const { exec } = cp` chains
        if not _bind_pass(tokens, bindings):
            break
    return bindings


def _bind_pass(tokens: list[Token], bindings: dict[str, str]) -> bool:
    added = False
    size = len(tokens)
    for index, token in enumerate(tokens):
        if token.kind == IDENT and token.value == "from":
            if index + 1 < size and tokens[index + 1].kind == STR:
                added |= _bind_import(tokens, index, tokens[index + 1].value, bindings)
        elif (
            token.kind == IDENT
            and token.value in ("require", "import")
            and index + 3 < size
            and tokens[index + 1].value == "("
            and tokens[index + 2].kind == STR
            and tokens[index + 3].value == ")"
        ):
            module = tokens[index + 2].value
            added |= _bind_assignment(
                tokens, index, module, _props_after(tokens, index + 3), bindings
            )
        elif token.value == "=" and token.kind == PUNCT and index + 1 < size:
            source = tokens[index + 1]
            if source.kind == IDENT and source.value not in ("require", "import", "await"):
                target = bindings.get(source.value)
                if target is not None and "#" not in target:
                    added |= _bind_assignment(
                        tokens, index + 1, target, _props_after(tokens, index + 1), bindings
                    )
    return added


def _props_after(tokens: list[Token], index: int) -> list[str]:
    """``.a.b`` property names following a call, e.g. ``cp.default.exec`` -> ``['exec']``."""
    props: list[str] = []
    position = index + 1
    size = len(tokens)
    while (
        position + 1 < size and tokens[position].value == "." and tokens[position + 1].kind == IDENT
    ):
        name = tokens[position + 1].value
        position += 2
        if position < size and tokens[position].value == "(":
            break  # `cp.exec.bind(cp)`: the call is not a plain property access
        if name != "default":
            props.append(name)
    return props


def _bind_assignment(
    tokens: list[Token], position: int, module: str, props: Iterable[str], bindings: dict[str, str]
) -> bool:
    """Bind the left-hand side of the ``=`` that precedes ``position`` to ``module``."""
    equal = position - 1
    if equal >= 0 and tokens[equal].value == "await":
        equal -= 1
    if equal < 0 or tokens[equal].value != "=":
        return False
    exported = list(props)
    default, pairs = _lhs(tokens, equal)
    added = False
    if default is not None:
        target = module if not exported else f"{module}#{exported[-1]}"
        added |= _remember(bindings, default, target)
    for local, name in pairs:
        added |= _remember(bindings, local, f"{module}#{name}")
    return added


def _remember(bindings: dict[str, str], name: str, target: str) -> bool:
    if target.split("#", 1)[0] not in KNOWN_MODULES or name in bindings:
        return False
    bindings[name] = target
    return True


def _lhs(tokens: list[Token], equal: int) -> tuple[str | None, list[tuple[str, str]]]:
    """Binding left of ``=``: ``(name, [(local, exported), ...])`` for a destructuring pattern."""
    end, depth, index = equal - 1, 0, equal - 1
    while index >= 0:  # step over a TypeScript type annotation such as `const x: Foo =`
        value = tokens[index].value
        if value in (")", "]", "}", ">", ">>", ">>>"):
            depth += 1
        elif value in ("(", "[", "{", "<", "<<"):
            depth -= 1
        elif depth == 0 and value == ":":
            end = index - 1
            break
        elif depth == 0 and (value in (";", ",", "(", "{", "}") or tokens[index].value in _DECLARE):
            break
        index -= 1
    if end < 0:
        return None, []
    last = tokens[end]
    if last.kind == IDENT and last.value not in _DECLARE:
        return last.value, []
    if last.value == "}":
        return None, _destructure_names(tokens, end)
    return None, []


def _destructure_names(tokens: list[Token], close: int) -> list[tuple[str, str]]:
    """``(local, exported)`` pairs inside the object pattern whose ``}`` is at ``close``."""
    start, depth = close, 0
    while start >= 0:
        value = tokens[start].value
        if value == "}":
            depth += 1
        elif value == "{":
            depth -= 1
            if depth == 0:
                break
        start -= 1
    names: list[tuple[str, str]] = []
    index = start + 1
    while index < close:
        token = tokens[index]
        if token.kind != IDENT:
            index += 1
            continue
        exported = token.value
        index += 1
        local = exported
        if index < close and tokens[index].value == ":":
            index += 1
            if index < close and tokens[index].kind == IDENT:
                local = tokens[index].value
                index += 1
        names.append((local, exported))
        index = _skip_item(tokens, index, close)
    return names


def _skip_item(tokens: list[Token], index: int, limit: int) -> int:
    """Advance to the next top-level comma (or ``limit``), skipping nested brackets."""
    depth = 0
    while index < limit:
        value = tokens[index].value
        if value in ("(", "[", "{", "<", "<<"):
            depth += 1
        elif value in (")", "]", "}", ">", ">>", ">>>"):
            depth -= 1
        elif value == "," and depth <= 0:
            return index + 1
        index += 1
    return index


def _bind_import(
    tokens: list[Token], from_index: int, module: str, bindings: dict[str, str]
) -> bool:
    """Bind the names in the ``import ... from 'module'`` clause ending at ``from_index``."""
    index, depth = from_index - 1, 0
    while index >= 0:
        value = tokens[index].value
        if value in (")", "]", "}"):
            depth += 1
        elif value in ("(", "[", "{"):
            depth -= 1
        elif depth == 0 and tokens[index].kind == IDENT and tokens[index].value == "import":
            break
        elif depth == 0 and value == ";":
            return False  # `export ... from`, not a static import
        index -= 1
    if index < 0:
        return False
    clause = tokens[index + 1 : from_index]
    if not clause:
        return False
    if clause[0].value == "type":
        return False  # `import type X` is erased at compile time
    added, position = False, 0
    if clause[position].kind == IDENT:  # default import
        added |= _remember(bindings, clause[position].value, module)
        position += 1
        if position < len(clause) and clause[position].value == ",":
            position += 1
    if position < len(clause) and clause[position].value == "*":
        if position + 2 < len(clause) and clause[position + 1].value == "as":
            added |= _remember(bindings, clause[position + 2].value, module)
        position += 3
    if position < len(clause) and clause[position].value == "{":
        index = position + 1
        while index < len(clause) and clause[index].value != "}":
            token = clause[index]
            if token.kind != IDENT:
                index += 1
                continue
            exported = token.value
            if exported == "type" and index + 1 < len(clause) and clause[index + 1].kind == IDENT:
                index += 2  # inline type-only specifier
                continue
            index += 1
            local = exported
            if index + 1 < len(clause) and clause[index].value == "as":
                local = clause[index + 1].value
                index += 2
            added |= _remember(bindings, local, f"{module}#{exported}")
    return added


@dataclass(frozen=True)
class Span:
    """Token range (inclusive) of one tool registration call."""

    open: int
    close: int
    name: str


TOOL_REGISTRARS = frozenset(
    {
        "registerTool",
        "registerToolHandler",
        "tool",
        "addTool",
        "registerFunction",
        "registerCommand",
        "setRequestHandler",
    }
)
TOOL_CLASSES = frozenset({"Tool", "MCPTool", "ToolDefinition", "ServerTool"})


def registration_spans(tokens: list[Token], pairs: dict[int, int]) -> list[Span]:
    """Token spans of tool registrations such as ``server.registerTool(...)``."""
    spans: list[Span] = []
    for index, token in enumerate(tokens):
        if token.kind != IDENT:
            continue
        previous = tokens[index - 1].value if index else None
        is_method = previous in (".", "?.") and token.value in TOOL_REGISTRARS
        is_class = previous == "new" and token.value in TOOL_CLASSES
        if not (is_method or is_class):
            continue
        open_index = call_open(tokens, index)
        if open_index is None or open_index not in pairs:
            continue
        close_index = pairs[open_index]
        if token.value == "setRequestHandler" and not _is_call_tool_handler(
            tokens, open_index, close_index
        ):
            continue
        spans.append(Span(open_index, close_index, token.value))
    return spans


def _is_call_tool_handler(tokens: list[Token], open_index: int, close_index: int) -> bool:
    """True when the first argument of ``setRequestHandler`` names a CallTool schema."""
    for token in tokens[open_index + 1 : close_index]:
        if token.value == ",":
            return False
        if token.kind == IDENT and "CallTool" in token.value:
            return True
    return False


@dataclass(frozen=True)
class Sources:
    """Names an LLM-controlled tool argument can reach the handler under."""

    params: frozenset[str] = frozenset()
    """Destructured parameters, e.g. ``path`` in ``({ path }) => ...``."""
    carriers: frozenset[str] = frozenset()
    """Whole argument objects, e.g. ``args`` in ``(args) => ...``."""

    def __bool__(self) -> bool:
        return bool(self.params or self.carriers)


_EXEC_NAMES = frozenset({"execute", "handler", "run", "callback", "cb", "fn", "func", "tool"})


def handler_sources(tokens: list[Token], pairs: dict[int, int], span: Span) -> Sources:
    """Collect the parameters of the callbacks passed directly to a registration call."""
    params: set[str] = set()
    carriers: set[str] = set()
    parens = braces = 0
    for index in range(span.open, span.close + 1):
        token = tokens[index]
        if token.kind == PUNCT and token.value != "=>":
            if token.value == "(":
                parens += 1
            elif token.value == ")":
                parens -= 1
            elif token.value == "{":
                braces += 1
            elif token.value == "}":
                braces -= 1
            continue
        if parens != 1 or braces > 1:
            continue  # nested inside the callback body or a nested call
        if token.value == "=>":
            found = _arrow_params(tokens, pairs, index)
        elif token.value == "function":
            found = _function_params(tokens, pairs, index)
        elif token.value in _EXEC_NAMES:
            found = _method_params(tokens, pairs, index)
        else:
            continue
        params |= found.params
        carriers |= found.carriers
    return Sources(frozenset(params), frozenset(carriers))


def _arrow_params(tokens: list[Token], pairs: dict[int, int], arrow: int) -> Sources:
    if arrow >= 1 and tokens[arrow - 1].value == ")":
        return _group_params(tokens, pairs, arrow - 1)
    if arrow >= 1 and tokens[arrow - 1].kind == IDENT:
        return Sources(carriers=frozenset({tokens[arrow - 1].value}))
    return Sources()


def _function_params(tokens: list[Token], pairs: dict[int, int], keyword: int) -> Sources:
    position = keyword + 1
    if position < len(tokens) and tokens[position].kind == IDENT:
        position += 1  # function name
    if position < len(tokens) and tokens[position].value == "(":
        return _group_params(tokens, pairs, position)
    return Sources()


def _method_params(tokens: list[Token], pairs: dict[int, int], name: int) -> Sources:
    """Parameters of a method-shorthand callback such as ``execute({ path }) { ... }``."""
    position = name + 1
    if position not in pairs or tokens[position].value != "(":
        return Sources()
    close = pairs[position]
    if close + 1 >= len(tokens) or tokens[close + 1].value != "{":
        return Sources()
    return _group_params(tokens, pairs, position)


def _group_params(tokens: list[Token], pairs: dict[int, int], bracket: int) -> Sources:
    """Parse the parameter list between the matching brackets at ``bracket``."""
    other = pairs.get(bracket)
    if other is None:
        return Sources()
    open_index, close_index = min(bracket, other), max(bracket, other)
    return _parse_params(tokens[open_index + 1 : close_index])


def _parse_params(tokens: list[Token]) -> Sources:
    params: set[str] = set()
    carriers: set[str] = set()
    index, size = 0, len(tokens)
    while index < size:
        value = tokens[index].value
        if value == ",":
            index += 1
        elif value == "{":
            index = _destructure(tokens, index, params)
        elif value == ":":
            # TypeScript annotation for the previous parameter, e.g. `({ path }: Args)`.
            index = _skip_item(tokens, index, size)
        elif value == "[":
            index = _skip_item(tokens, index, size)
        elif tokens[index].kind == IDENT:
            carriers.add(value)
            index = _skip_item(tokens, index, size)
        else:
            index += 1
    return Sources(frozenset(params), frozenset(carriers))


def _destructure(tokens: list[Token], open_index: int, params: set[str]) -> int:
    """Collect the local names in the object pattern opening at ``open_index``."""
    index, depth, expect_local = open_index + 1, 1, False
    size = len(tokens)
    while index < size and depth > 0:
        token = tokens[index]
        if token.value == "{":
            depth += 1
        elif token.value == "}":
            depth -= 1
        elif token.value == ",":
            expect_local = False
        elif token.value == ":":
            expect_local = True
        elif token.value in ("=", "["):
            index = _skip_default(tokens, index)
            continue
        elif token.kind == IDENT and (expect_local or not _next_is(tokens, index, ":")):
            # `path` or `path: alias`: the local name is what the handler sees.
            params.add(token.value)
        index += 1
    return index


def _skip_default(tokens: list[Token], index: int) -> int:
    """Skip a default value or nested pattern up to the next comma or enclosing ``}``."""
    depth = 0
    while index < len(tokens):
        value = tokens[index].value
        if value in ("(", "[", "{"):
            depth += 1
        elif value in (")", "]", "}"):
            if depth == 0:
                return index
            depth -= 1
        elif value == "," and depth == 0:
            return index + 1
        index += 1
    return index


def _next_is(tokens: list[Token], index: int, value: str) -> bool:
    return index + 1 < len(tokens) and tokens[index + 1].value == value
