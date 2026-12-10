"""Category 4 detectors: dangerous execution sinks in MCP server code (MCP010-MCP012).

MCP010/MCP011 flag command-injection sinks anywhere in a server's source. MCP012
is deliberately narrow: it only looks inside tool handlers, at file sinks whose
argument is a handler parameter, and stays quiet when the handler resolves or
validates paths first.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator

from mcp_guard.analysis.js import (
    FS_MODULES,
    SHELL_MODULES,
    JsContext,
    call_open,
    handler_sources,
    member_chain,
    module_name_at_root,
    registration_spans,
)
from mcp_guard.analysis.jstokens import IDENT, PUNCT, REGEX, TMPL, Token
from mcp_guard.analysis.python import PyContext, call_trail, is_guard_call
from mcp_guard.detectors.base import Draft

MCP010, MCP011, MCP012 = "MCP010", "MCP011", "MCP012"

# --------------------------------------------------------------------------- MCP010 (Python)

_PYTHON_EVAL = frozenset({"eval", "exec"})
_OS_SHELL = frozenset({"os.system", "os.popen", "os.popen2", "os.popen3", "os.popen4"})
_ALWAYS_SHELL = frozenset(
    {"asyncio.create_subprocess_shell", "subprocess.getoutput", "subprocess.getstatusoutput"}
)
_SUBPROCESS = frozenset({"run", "call", "check_call", "check_output", "Popen"})


def _python_exec_sink(ctx: PyContext, call: ast.Call) -> str | None:
    """Why ``call`` is a command-injection sink, or ``None`` when it is not one."""
    if isinstance(call.func, ast.Name) and call.func.id in _PYTHON_EVAL:
        return f"`{call.func.id}()` executes arbitrary Python code"
    dotted = ctx.dotted(call.func)
    if dotted in _OS_SHELL or dotted in _ALWAYS_SHELL:
        return f"`{dotted}()` runs its argument through a shell"
    if (
        dotted is not None
        and dotted.removeprefix("subprocess.") in _SUBPROCESS
        and any(
            keyword.arg == "shell"
            and isinstance(keyword.value, ast.Constant)
            and bool(keyword.value.value)
            for keyword in call.keywords
        )
    ):
        return f"`{dotted}()` invoked with `shell=True`"
    return None


def python_command_injection(ctx: PyContext) -> Iterator[Draft]:
    """MCP010: ``shell=True``, ``os.system()``, ``eval()`` and ``exec()`` in Python source."""
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call):
            continue
        sink = _python_exec_sink(ctx, node)
        if sink is None:
            continue
        message = sink
        parameters = ctx.params_in_scope(node)
        if node.args:
            sources = sorted(_names_in(node.args[0]) & parameters)
            if sources:
                listed = ", ".join(f"`{name}`" for name in sources)
                message += f"; the argument is built from tool input parameter(s) {listed}"
        handler = ctx.handler_for(node)
        if handler is not None:
            message += f" (inside tool handler `{handler.label}`)"
        yield Draft(MCP010, message, node.lineno, node.col_offset + 1)


def _names_in(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


# --------------------------------------------------------------------------- MCP012 (Python)

_FILE_FUNCTIONS = frozenset(
    {
        "open",
        "io.open",
        "codecs.open",
        "os.remove",
        "os.unlink",
        "os.rename",
        "os.replace",
        "os.rmdir",
        "os.mkdir",
        "os.makedirs",
        "shutil.rmtree",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.copytree",
        "shutil.move",
        "aiofiles.open",
        "anyio.open_file",
    }
)
_PATH_METHODS = frozenset(
    {
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "open",
        "unlink",
        "mkdir",
        "rmdir",
        "touch",
        "rename",
        "replace",
        "symlink_to",
        "hardlink_to",
        "iterdir",
        "glob",
        "rglob",
    }
)
_METHODS_TAKING_PATHS = frozenset({"open", "rename", "replace", "symlink_to", "hardlink_to"})


def _path_expressions(ctx: PyContext, call: ast.Call) -> list[ast.expr] | None:
    """Expressions of ``call`` that hold a file path, or ``None`` when it is not a file sink."""
    keywords = [keyword.value for keyword in call.keywords]
    if isinstance(call.func, ast.Name):
        return [*call.args, *keywords] if call.func.id in _FILE_FUNCTIONS else None
    if isinstance(call.func, ast.Attribute):
        if ctx.dotted(call.func) in _FILE_FUNCTIONS:
            return [*call.args, *keywords]
        if call.func.attr in _PATH_METHODS:
            arguments = call.args if call.func.attr in _METHODS_TAKING_PATHS else []
            return [call.func.value, *arguments, *keywords]
    return None


def _tainted_parameters(node: ast.AST, parameters: frozenset[str], found: set[str]) -> None:
    """Collect handler parameters that reach ``node``; sanitising calls stop the walk."""
    if isinstance(node, ast.Call) and is_guard_call(call_trail(node.func)):
        return  # resolved / normalised / validated before use
    if isinstance(node, ast.Name) and node.id in parameters:
        found.add(node.id)
    for child in ast.iter_child_nodes(node):
        _tainted_parameters(child, parameters, found)


def python_path_traversal(ctx: PyContext) -> Iterator[Draft]:
    """MCP012: tool-handler parameters passed straight to file sinks in Python source."""
    for handler in ctx.handlers:
        for node in ast.walk(handler.func):
            if not isinstance(node, ast.Call):
                continue
            expressions = _path_expressions(ctx, node)
            if expressions is None:
                continue
            found: set[str] = set()
            for expression in expressions:
                _tainted_parameters(expression, handler.params, found)
            if not found or any(line < node.lineno for line in handler.guards):
                continue
            sink = call_trail(node.func) or "file sink"
            yield Draft(
                MCP012,
                f'Tool `{handler.label}` passes parameter "{sorted(found)[0]}" straight to '
                f"`{sink}()` without resolving it against a root or checking containment",
                node.lineno,
                node.col_offset + 1,
            )


# --------------------------------------------------------------------------- shared JS helpers

_SHELL_FUNCTIONS = frozenset({"exec", "execSync", "spawn", "execFile", "fork"})
_SHELL_PASSTHROUGH = frozenset({"exec", "execSync"})


def _split_arguments(tokens: list[Token]) -> list[list[Token]]:
    """Split the tokens between call parentheses at top-level commas."""
    groups: list[list[Token]] = [[]]
    depth = 0
    for token in tokens:
        if token.kind == PUNCT:
            if token.value in "([{":
                depth += 1
            elif token.value in ")]}":
                depth -= 1
            elif token.value == "," and depth == 0:
                groups.append([])
                continue
        groups[-1].append(token)
    return groups


def _dynamic(argument: list[Token]) -> str | None:
    """``"a template literal"``, ``"a dynamic value"`` or ``None`` for a constant argument."""
    for token in argument:
        if token.kind == TMPL and token.interp:
            return "a template literal"
        if token.kind in (IDENT, REGEX) or (
            token.kind == PUNCT and token.value not in ("+", "(", ")")
        ):
            return "a dynamic value"
    return None


def _is_definition(tokens: list[Token], index: int, close_index: int) -> bool:
    """True for ``function exec()`` and for method definitions such as ``exec(x) {``."""
    if index and tokens[index - 1].value == "function":
        return True
    return close_index + 1 < len(tokens) and tokens[close_index + 1].value == "{"


def _shell_module(ctx: JsContext, index: int) -> str | None:
    """``child_process``/``shelljs`` module a shell function at ``index`` comes from, if any."""
    tokens = ctx.tokens
    if index == 0:
        return None
    name, previous = tokens[index].value, tokens[index - 1]
    if previous.value in (".", "?."):
        root, chain, expression = member_chain(tokens, index)
        module = module_name_at_root(tokens, root) if expression else None
        if module is None and not expression and root is not None:
            target = ctx.bindings.get(tokens[root].value)
            if target is not None and "#" not in target:
                module = target
        if module not in SHELL_MODULES or not set(chain[1:-1]) <= {"promises", "default"}:
            return None
        return module
    target = ctx.bindings.get(name)
    if target is None or target.split("#", 1)[0] not in SHELL_MODULES:
        return None
    return target if target.split("#", 1)[1] in _SHELL_FUNCTIONS else None


# --------------------------------------------------------------------------- MCP011


def js_command_injection(ctx: JsContext) -> Iterator[Draft]:
    """MCP011: ``exec``/``execSync`` (and ``spawn`` with ``shell: true``) with dynamic arguments."""
    tokens, pairs = ctx.tokens, ctx.pairs
    for index, token in enumerate(tokens):
        # A local alias (`execSync as run`) is bound to the real function name.
        imported = ctx.bindings.get(token.value, "").partition("#")[2]
        if token.kind != IDENT or not (
            token.value in _SHELL_FUNCTIONS or imported in _SHELL_FUNCTIONS
        ):
            continue
        open_index = call_open(tokens, index)
        if open_index is None or open_index not in pairs:
            continue
        close_index = pairs[open_index]
        if _is_definition(tokens, index, close_index) or _shell_module(ctx, index) is None:
            continue
        arguments = _split_arguments(tokens[open_index + 1 : close_index])
        function = imported or token.value
        if function in _SHELL_PASSTHROUGH:
            kind = _dynamic(arguments[0]) if arguments else None
        elif _has_shell_true(arguments):
            kind = "dynamic arguments" if any(_dynamic(group) for group in arguments[:2]) else None
        else:
            kind = None
        if kind is not None:
            label = (
                f"`{function}()` (imported as `{token.value}`)"
                if imported and imported != token.value
                else f"`{token.value}()`"
            )
            yield Draft(
                MCP011,
                f"{label} is called with {kind}, so tool input can reach a shell",
                token.line,
                token.col + 1,
            )


def _has_shell_true(groups: list[list[Token]]) -> bool:
    return any(
        first.value == "shell" and colon.value == ":" and value.value == "true"
        for group in groups
        for first, colon, value in zip(group, group[1:], group[2:], strict=False)
    )


# --------------------------------------------------------------------------- MCP012 (JS)

_READ_SINKS = frozenset(
    {"readFile", "readFileSync", "createReadStream", "open", "openSync", "readdir", "readdirSync"}
)
_WRITE_SINKS = frozenset(
    {
        "writeFile",
        "writeFileSync",
        "appendFile",
        "appendFileSync",
        "createWriteStream",
        "unlink",
        "unlinkSync",
        "rm",
        "rmSync",
        "rmdir",
        "rmdirSync",
        "rename",
        "renameSync",
        "copyFile",
        "copyFileSync",
        "truncate",
        "truncateSync",
    }
)
_FILE_SINKS = _READ_SINKS | _WRITE_SINKS
_GENERIC_SINKS = frozenset(
    {
        "open",
        "openSync",
        "rm",
        "rmSync",
        "rename",
        "renameSync",
        "truncate",
        "truncateSync",
        "readdir",
        "readdirSync",
    }
)
"""Names that are file operations only when called on an fs object."""
_FS_OBJECTS = frozenset({"fs", "fsp", "fspromises", "fsextra", "gracefulfs", "nodefs", "volume"})
_JS_GUARDS = frozenset(
    {
        "resolve",
        "normalize",
        "realpath",
        "realpathSync",
        "isAbsolute",
        "relative",
        "startsWith",
        "endsWith",
        "isPathInside",
        "isPathInsideSync",
        "assertSafePath",
        "assertInRoot",
        "safeJoin",
        "sanitizePath",
        "secureFilename",
        "validatePath",
        "checkPath",
        "ensureInside",
        "isSubpath",
    }
)
_INTERPOLATION = re.compile(r"\$\{([^}]*)\}")


def _is_fs_sink(ctx: JsContext, index: int) -> bool:
    """True when the call at ``index`` is a file-system operation (``fs.readFile``, an import)."""
    tokens = ctx.tokens
    name = tokens[index].value
    previous = tokens[index - 1] if index else None
    if previous is not None and previous.value in (".", "?."):
        if name not in _GENERIC_SINKS:
            return True
        root, _chain, expression = member_chain(tokens, index)
        if expression or root is None:
            return False
        target = ctx.bindings.get(tokens[root].value)
        if target is not None and "#" not in target and target in FS_MODULES:
            return True
        return tokens[root].value.lower() in _FS_OBJECTS
    target = ctx.bindings.get(name)
    return target is not None and target.split("#", 1)[0] in FS_MODULES


def _is_lookup_key(argument: list[Token], position: int) -> bool:
    """True for the ``name`` in ``TRUSTED[name]``: a key into a table, not a path itself."""
    before = argument[position - 1].value if position else None
    after = argument[position + 1].value if position + 1 < len(argument) else None
    return before == "[" and after == "]"


def _tainted_source(argument: list[Token], names: frozenset[str]) -> str | None:
    """The first handler parameter (or argument object) used in ``argument``."""
    for position, token in enumerate(argument):
        is_member = position and argument[position - 1].value in (".", "?.")
        if (
            token.kind == IDENT
            and not is_member
            and token.value in names
            and not _is_lookup_key(argument, position)
        ):
            return token.value
        if token.kind == TMPL and token.interp:
            for expression in _INTERPOLATION.findall(token.value):
                for name in names:
                    if re.search(rf"(?<![\w$.]){re.escape(name)}\b", expression):
                        return name
    return None


def _guarded(tokens: list[Token], start: int, limit: int) -> bool:
    """True when a path-validation call appears in ``tokens[start:limit]``."""
    return any(
        tokens[index].kind == IDENT
        and tokens[index].value in _JS_GUARDS
        and tokens[index + 1 : index + 2]
        and tokens[index + 1].value == "("
        for index in range(start, limit)
    )


def js_path_traversal(ctx: JsContext) -> Iterator[Draft]:
    """MCP012: tool-handler parameters passed straight to file sinks in JS/TS source."""
    tokens, pairs = ctx.tokens, ctx.pairs
    for span in registration_spans(tokens, pairs):
        sources = handler_sources(tokens, pairs, span)
        if not sources:
            continue
        names = sources.params | sources.carriers
        for index in range(span.open + 1, span.close):
            token = tokens[index]
            if token.kind != IDENT or token.value not in _FILE_SINKS:
                continue
            open_index = call_open(tokens, index)
            if open_index is None or open_index not in pairs:
                continue
            close_index = pairs[open_index]
            if _is_definition(tokens, index, close_index) or not _is_fs_sink(ctx, index):
                continue
            arguments = _split_arguments(tokens[open_index + 1 : close_index])
            source = _tainted_source(arguments[0], names) if arguments else None
            if source is None or _guarded(tokens, span.open, close_index):
                continue
            yield Draft(
                MCP012,
                f'Tool handler passes parameter "{source}" straight to `{token.value}()` '
                "without resolving it against a root or checking containment",
                token.line,
                token.col + 1,
            )
