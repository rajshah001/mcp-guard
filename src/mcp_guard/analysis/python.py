"""Python AST helpers shared by the Python detectors.

Builds an import-aware view of a module: which local names refer to
``os.system``/``subprocess.run``/..., which functions are MCP tool handlers
(decorated or registered by name), and small taint/guard utilities used to judge
path handling inside those handlers.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

FunctionDef = ast.FunctionDef | ast.AsyncFunctionDef

PATH_GUARDS = frozenset(
    {
        "resolve",
        "absolute",
        "realpath",
        "abspath",
        "normpath",
        "is_relative_to",
        "relative_to",
        "commonpath",
        "commonprefix",
        "samefile",
        "is_absolute",
        "startswith",
        "endswith",
        "secure_filename",
        "basename",
        "sanitize_path",
        "safe_join",
        "validate_path",
        "is_safe_path",
        "ensure_within",
        "is_within",
        "resolve_path",
    }
)
"""Calls whose presence before a file sink means the path was checked."""
_GUARD_NAME = re.compile(
    r"^(?:resolve|validate|check|assert|sanitize|safe|secure|ensure|normalize|contain"
    r"|guard|within|inside)(?:_|$)"
)


def is_guard_call(trail: str | None) -> bool:
    """True for calls that validate or normalise a path before it is used.

    Covers the well-known helpers (``resolve()``, ``is_relative_to()``, ...) and
    project helpers named for the job: ``resolve_inside_root()``, ``validate_path()``,
    ``assert_in_root()``.
    """
    if not trail:
        return False
    name = trail.lstrip("_")
    return name in PATH_GUARDS or _GUARD_NAME.match(name) is not None

TOOL_DECORATORS = frozenset(
    {
        "tool",
        "call_tool",
        "list_tools",
        "mcp_tool",
        "function_tool",
        "structured_tool",
        "agent_tool",
        "register_tool",
    }
)
_REGISTRY_CALLS = frozenset(
    {
        "add_tool",
        "register_tool",
        "registerTool",
        "register_function",
        "registerToolHandler",
        "Tool",
        "FunctionTool",
        "ToolDefinition",
        "MCPTool",
    }
)


@dataclass(frozen=True)
class Handler:
    """A function exposed to the model as an MCP tool."""

    func: FunctionDef
    params: frozenset[str]
    guards: frozenset[int]
    """Line numbers of path-validation calls/comparisons inside the handler."""
    label: str


@dataclass
class PyContext:
    """A parsed Python module plus indexes used by the Python detectors."""

    path: Path
    rel: str
    text: str
    tree: ast.Module
    imports: dict[str, str] = field(default_factory=dict)
    """Local name -> fully qualified module path (``sp`` -> ``subprocess``)."""
    handlers: list[Handler] = field(default_factory=list)
    _parents: dict[ast.AST, ast.AST] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for parent in ast.walk(self.tree):
            for child in ast.iter_child_nodes(parent):
                self._parents[child] = parent
        self.imports = _resolve_imports(self.tree)
        self.handlers = _find_handlers(self.tree)

    def dotted(self, node: ast.AST) -> str | None:
        """Fully qualified name of a call target such as ``subprocess.run``.

        Local aliases are resolved (``import os as opsys`` -> ``os.system``); when
        the target is not a plain dotted name (e.g. ``factory().run``) returns ``None``.
        """
        parts: list[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name):
            parts.append(self.imports.get(node.id, node.id))
            return ".".join(reversed(parts))
        return None

    def enclosing_function(self, node: ast.AST) -> FunctionDef | None:
        """Nearest enclosing ``def``/``async def``, or ``None``."""
        current = self._parents.get(node)
        while current is not None:
            if isinstance(current, ast.FunctionDef | ast.AsyncFunctionDef):
                return current
            current = self._parents.get(current)
        return None

    def params_in_scope(self, node: ast.AST) -> frozenset[str]:
        """Parameter names of the function that contains ``node``."""
        function = self.enclosing_function(node)
        return _param_names(function) if function is not None else frozenset()

    def handler_for(self, node: ast.AST) -> Handler | None:
        """The tool handler that contains ``node``, if any."""
        function = self.enclosing_function(node)
        for handler in self.handlers:
            if handler.func is function:
                return handler
        return None


def parse_python(path: Path, rel: str, text: str) -> PyContext:
    """Parse Python source (raises :class:`SyntaxError` on invalid input)."""
    tree = ast.parse(text, filename=str(path))
    return PyContext(path=path, rel=rel, text=text, tree=tree)


def call_trail(node: ast.expr) -> str | None:
    """Last component of a call target: ``os.path.join`` -> ``join``, ``eval`` -> ``eval``."""
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def string_constants(node: ast.AST | None) -> Iterator[ast.Constant]:
    """Yield every string constant inside ``node``.

    Fragments of f-strings are skipped: on their own they are not whole strings.
    """
    if node is None:
        return
    stack = [node]
    while stack:
        current = stack.pop()
        if isinstance(current, ast.JoinedStr):
            continue
        if isinstance(current, ast.Constant) and isinstance(current.value, str):
            yield current
        stack.extend(ast.iter_child_nodes(current))


def _resolve_imports(tree: ast.Module) -> dict[str, str]:
    imports: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                imports[alias.asname or top] = alias.name if alias.asname else top
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for alias in node.names:
                imports[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return imports


def _param_names(function: FunctionDef) -> frozenset[str]:
    arguments = function.args
    names = [arg.arg for arg in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)]
    if arguments.vararg:
        names.append(arguments.vararg.arg)
    if arguments.kwarg:
        names.append(arguments.kwarg.arg)
    return frozenset(names)


def _is_tool_decorator(decorator: ast.expr) -> bool:
    target = decorator.func if isinstance(decorator, ast.Call) else decorator
    name = call_trail(target)
    return name is not None and (name in TOOL_DECORATORS or name.endswith("_tool"))


def _registered_names(tree: ast.Module) -> set[str]:
    """Function names passed to registry calls such as ``mcp.add_tool(read_file)``."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        trail = call_trail(node.func)
        if trail not in _REGISTRY_CALLS:
            continue
        for argument in (*node.args, *(keyword.value for keyword in node.keywords)):
            names.update(
                child.id for child in ast.walk(argument) if isinstance(child, ast.Name)
            )
    return names


def _find_handlers(tree: ast.Module) -> list[Handler]:
    registered = _registered_names(tree)
    handlers: list[Handler] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            continue
        decorated = any(_is_tool_decorator(decorator) for decorator in node.decorator_list)
        if not decorated and node.name not in registered:
            continue
        guards = frozenset(_guard_lines(node))
        handlers.append(Handler(node, _param_names(node), guards, node.name))
    return handlers


def _guard_lines(function: FunctionDef) -> Iterator[int]:
    """Lines of path-containment checks inside a handler (``resolve()``, ``".." in p``, ...)."""
    for node in ast.walk(function):
        if isinstance(node, ast.Compare):
            for part in (*node.comparators, node.left):
                if (
                    isinstance(part, ast.Constant)
                    and isinstance(part.value, str)
                    and ".." in part.value
                ):
                    yield node.lineno
                    break
        elif isinstance(node, ast.Call) and is_guard_call(call_trail(node.func)):
            yield node.lineno
